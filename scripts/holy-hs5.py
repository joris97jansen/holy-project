#!/usr/bin/python3
"""One HS5 dispatcher worker for owner-approved repository issues."""
import argparse
from contextlib import contextmanager, nullcontext
from copy import copy, deepcopy
import fcntl
import hashlib
from itertools import islice
import json
import os
from pathlib import Path, PurePosixPath
import pwd
from queue import Empty, SimpleQueue
import re
import secrets
import shutil
import signal
import stat
import sys
from threading import get_native_id, Thread
import time
import tomllib
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

# Isolated Python deliberately excludes the script directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import workflow_v2 as workflow
from workflow_v2 import diagnostic_text
import hs5_publication as publication
from hs5_runtime import (
    AppServer, AttemptError, BOUNDED_LIST, BoundedLimit, CODEX_STANDARD_SPEED_ARGS, COORDINATION_MEMORY,
    EVIDENCE_LIMIT, METADATA_BYTES, MIB,
    REFERENCE_DOMAINS, ResourceWait, THREAD_ID, WORKLOAD_CLASSES, Runner, git, codex_specialist_args, git_text,
    json_bytes, materialize_tree, memory_decision, memory_snapshot, sha, source_snapshot, verify_materialized,
    workload_profiles,
)


LABEL = "holy-server-ready"
REF = "refs/holy-hs5/master"  # Private tracking ref, independent of the remote branch.
MOUNT = Path("/srv/engineering")
STATE = MOUNT / ".holy-hs5"
ANCHOR = Path("/var/lib/holy-hs5")
CODEX = Path("/usr/local/lib/holy-hs5/codex/bin/codex")
QUALIFICATION = MOUNT / ".holy-hs5-qualification"
RUNTIME_TMP = Path("/hq/runtime")
# Codex otherwise mounts a synthetic .git at the root of this disposable directory.
RUNTIME_TMP_RULE = (b'\n[permissions.holy-checks.filesystem]\n'
                    b'"/hq/runtime" = "write"\n"/hq/runtime/.git" = "write"\n')
RUNTIME_TMP_PROBE = """
import os
from pathlib import Path
import stat
import sys
import tempfile

root = Path(sys.argv[1])
st = root.stat()
if (root.resolve() != root or len(os.fsencode(root)) > 38
        or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700
        or any(os.path.lexists(p / ".git") for p in (root, *root.parents))
        or not os.access(root, os.W_OK | os.X_OK)
        or os.statvfs(root).f_flag & getattr(os, "ST_NOEXEC", 0)):
    raise SystemExit("Unsafe qualification runtime temporary directory")
with tempfile.TemporaryFile(dir=root):
    pass
"""
RECOVERY_PROBE = """
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile

# These are the capabilities stateful local fixtures need under holy-checks.
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    with socket.create_connection(listener.getsockname(), timeout=2):
        pass
reader, writer = socket.socketpair()
with reader, writer:
    reader.settimeout(2)
    writer.sendall(b"x")
    assert reader.recv(1) == b"x"

fixture = next(path for path in Path.cwd().rglob("*")
               if stat.S_ISREG(path.lstat().st_mode))
with tempfile.TemporaryDirectory(prefix="holy-runtime-probe-") as directory:
    root = Path(directory)
    (root / "Cargo.toml").write_text(
        '[package]\\nname = "holy-runtime-probe"\\nversion = "0.0.0"\\nedition = "2021"\\n')
    (root / "build.rs").write_text('''fn main() {
        assert_eq!(std::env::temp_dir(),
                   std::path::PathBuf::from(std::env::var("HOLY_BUILD_TEMP").unwrap()));
    }''')
    (root / "src").mkdir()
    (root / "src/lib.rs").write_text('''#[test]
    fn runtime_temp() {
        use std::{fs, path::PathBuf};
        assert_eq!(std::env::temp_dir(),
                   std::path::PathBuf::from(std::env::var("HOLY_TEST_TEMP").unwrap()));
        let source = PathBuf::from(std::env::var_os("HOLY_COPY_SOURCE").unwrap());
        let copy = std::env::temp_dir().join("fixture-copy");
        let bytes = fs::read(&source).unwrap();
        assert!(fs::OpenOptions::new().write(true).open(&source).is_err());
        fs::copy(&source, &copy).unwrap();
        assert_eq!(fs::read(&copy).unwrap(), bytes);
        fs::write(&copy, b"mutated fixture").unwrap();
        assert_eq!(fs::read(&copy).unwrap(), b"mutated fixture");
        assert_eq!(fs::read(&source).unwrap(), bytes);
        fs::remove_file(copy).unwrap();
    }''')
    env = dict(os.environ, CARGO_TARGET_DIR=str(root / "target"),
               HOLY_BUILD_TEMP=os.environ["TMPDIR"], HOLY_TEST_TEMP=sys.argv[2],
               HOLY_COPY_SOURCE=str(fixture))
    subprocess.run([sys.argv[1], "test", "--offline", "--lib"], cwd=root, env=env, check=True)
"""
RUST = Path("/usr/local/lib/holy-hs5/rust-1.92.0/bin")
POLICY = Path("/etc/codex/requirements.toml")
PYTHON = "/usr/bin/python3"
SETTINGS = Path("/etc/holy-hs5/settings.json")
WORKFLOW = SETTINGS.parent / "active"
REVISIONS = SETTINGS.parent / "revisions"
SKILL_ROOT = Path("/etc/codex/skills")
UNIT = "holy-hs5.service"
PEER = "holy-hs5-peer.service"
GUARD = "/usr/local/bin/holy-engineering-shell"
SYSTEMCTL = "/usr/bin/systemctl"
OID = re.compile(r"[0-9a-f]{40}")
ACTIVE = {"creating", "running", "qualifying", "stopping"}
RETRIABLE = {"awaiting", "failed", "blocked", "cancelled", "interrupted"}
PLAN_QUALIFICATION_UNAVAILABLE = "Planned qualification capability is unavailable"
REVIEW_PACKET_STATES = {workflow.DRAFT, workflow.READY, "review-ready", "accepted", "superseded", "rejected"}
STOP = False
AUTHORITY_UID = 0


def safe_directory(path, owner):
    # The protected leaf and its ancestors must not be replaceable by an unprivileged user.
    for directory in (path, *path.parents):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
            raise AttemptError(f"Unsafe authority directory {directory}", systemic=True)
    if path.stat().st_mode & 0o077:
        raise AttemptError(f"Authority directory {path} is accessible to other users", systemic=True)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, data):
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}")
    try:
        with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                               0o600), "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


@contextmanager
def execution_lock(*, shared=False):
    with os.fdopen(os.open(STATE / "execution-lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
                           0o600), "rb") as lock:
        try:
            fcntl.flock(lock, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise AttemptError("HS5 execution slot already held") from error
        yield


@contextmanager
def qualification_lock(tick, *, wait=True):
    """Both systemd units share this one heavy-work slot. A stop releases it."""
    with os.fdopen(os.open(STATE / ".qualification-lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
                            0o600), "rb") as stream:
        while True:
            tick()
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if not wait:
                    yield False
                    return
                time.sleep(0.25)
        yield True


@contextmanager
def private_file(path, owner, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & 0o077
                or info.st_nlink != 1):
            raise AttemptError(f"Unsafe authority file {path.name}", systemic=True)
        if info.st_size > limit:
            raise AttemptError(f"Authority file {path.name} exceeds limit", systemic=True)
        yield stream


def private_read(path, owner, limit=EVIDENCE_LIMIT):
    with private_file(path, owner, limit) as stream:
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise AttemptError(f"Authority file {path.name} exceeds limit", systemic=True)
        return data


def ledger_lock(lock, mode, timeout):
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(lock, mode | fcntl.LOCK_NB)
            return
        except BlockingIOError as error:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AttemptError("HS5 ledger lock timed out", "interrupted", True) from error
            time.sleep(min(0.025, remaining))


class Ledger:
    def __init__(self, path, anchor, verify, owner=0):
        self.path, self.anchor, self.verify, self.owner = path, anchor, verify, owner

    @contextmanager
    def transaction(self, write=False, repair=False, timeout=1):
        if write:
            self.verify()
        flags = os.O_RDWR | os.O_CREAT if write else os.O_RDONLY
        with os.fdopen(os.open(self.path / "lock", flags | os.O_NOFOLLOW, 0o600),
                       "rb") as lock:
            ledger_lock(lock, fcntl.LOCK_EX if write else fcntl.LOCK_SH, timeout)
            state_path, checkpoint = self.path / "ledger.json", self.anchor / "generation"
            state = json.loads(private_read(state_path, self.owner))
            generation = state.get("generation")
            try:
                current = private_read(checkpoint, self.owner).decode().strip()
            except FileNotFoundError:
                current = None
            stale = not isinstance(generation, str) or current != generation
            if stale and not repair:
                raise AttemptError("HS5 ledger differs from host checkpoint. Reconcile restored state.",
                                   systemic=True)
            before = json_bytes(state) if write else None
            yield state
            if write and (json_bytes(state) != before or repair):
                state["generation"] = secrets.token_hex(16)
                # If only the first write survives, require explicit reconciliation.
                atomic(checkpoint, (state["generation"] + "\n").encode())
                atomic(state_path, json_bytes(state))

    def initialize(self):
        self.verify()
        with os.fdopen(os.open(self.path / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600),
                       "rb") as lock:
            ledger_lock(lock, fcntl.LOCK_EX, 1)
            if (self.path / "ledger.json").exists() or (self.anchor / "generation").exists():
                raise AttemptError("HS5 already has state. Use reconciliation for recovery.")
            generation = secrets.token_hex(16)
            atomic(self.anchor / "generation", (generation + "\n").encode())
            atomic(self.path / "ledger.json", json_bytes({
                "generation": generation, "paused": True, "manual": None, "hold": None,
                "approvals": {}, "attempts": {}, "queue": {},
            }))

    def update(self, record, **changes):
        with self.transaction(write=True) as state:
            attempt = state["attempts"][str(record["issue"])][-1]
            if attempt["id"] != record["id"]:
                raise AttemptError("Active attempt identity changed", systemic=True)
            attempt.update(changes)
            record.update(changes)

    def finish_review(self, record, expected="review-ready", *, accepting=False, binding=None, **changes):
        with self.transaction(write=True) as state:
            latest = state["attempts"][str(record["issue"])][-1]
            if latest["id"] != record["id"] or latest["status"] != expected:
                return False
            if accepting and (latest != record or latest.get("cancel") or STOP or state["paused"]
                              or state["manual"] or state["hold"]
                              or state["approvals"].get(str(record["issue"])) != record["approved"]
                              or binding is not None and WORKFLOW.resolve() != binding):
                return False
            latest.update(changes)
            record.update(changes)
            return True


class PublicationTipMoved(Exception):
    """Retry publication from verified default-branch metadata on the next poll."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class GitHub:
    def __init__(self, target, token=None, *, admission=None, verify_mutation=None):
        self.target = target
        self.repo = target["repository"]
        # Anonymous for ordinary HS5. Only the coordinator's publication client has a token.
        self.token = token
        self.client = build_opener(NoRedirect())
        self.remaining = None
        self.reset = 0
        self.admission = admission
        self.verify_mutation = verify_mutation

    def reserve(self, count):
        if self.remaining is not None and time.time() < self.reset and self.remaining < count:
            raise AttemptError("GitHub read quota cannot cover the required checks", "awaiting", True,
                               self.reset + 1)

    def observe_quota(self, headers):
        remaining, reset = headers.get("X-RateLimit-Remaining", ""), headers.get("X-RateLimit-Reset", "")
        if remaining.isdecimal() and reset.isdecimal():
            self.remaining, self.reset = int(remaining), int(reset)

    def get(self, suffix):
        return self.request("GET", suffix)

    def request(self, method, suffix, body=None, *, missing=False, log=False, archive=False):
        operation = "download hosted evidence" if log or archive else "read or update GitHub metadata"
        category = "git" if log or archive else "metadata"
        mutation = self.verify_mutation and method != "GET" and (
            suffix in ("/pulls", "/graphql", "/git/refs") or suffix.startswith(("/pulls/", "/git/refs/")))
        if mutation:
            self.verify_mutation()
        with self.admission(operation, category) if self.admission else nullcontext():
            return self._request(method, suffix, body, missing=missing, log=log, archive=archive)

    def _request(self, method, suffix, body, *, missing, log, archive):
        self.reserve(1)
        url = ("https://api.github.com/graphql" if suffix == "/graphql"
               else f"https://api.github.com/repos/{self.repo}{suffix}")
        if method != "GET" and not self.token:
            raise AttemptError("Publication credential unavailable", "awaiting")
        try:
            request = Request(url, method=method, data=json_bytes(body) if body is not None else None,
                              headers={"Accept": "application/vnd.github+json",
                                       "Content-Type": "application/json",
                                       "X-GitHub-Api-Version": "2022-11-28",
                                       "User-Agent": "holy-hs5"})
            if self.token:
                request.add_unredirected_header("Authorization", "Bearer " + self.token)
            if self.verify_mutation and method != "GET" and (
                    suffix in ("/pulls", "/graphql", "/git/refs") or suffix.startswith(("/pulls/", "/git/refs/"))):
                self.verify_mutation(final=True)
            with self.client.open(request, timeout=12) as response:
                self.observe_quota(response.headers)
                data = response.read(METADATA_BYTES + 1)
                if len(data) > METADATA_BYTES:
                    raise AttemptError("GitHub response exceeds limit", systemic=True)
                link = response.headers.get("Link", "")
                # Bound parser expansion in the coordinator before decoding.
                if self.admission and (len(data) > 2 * MIB
                                       or sum(data.count(c) for c in (b"{", b"[", b",", b":")) > 65536):
                    with self.admission("decode large GitHub response", "bounded"):
                        return json.loads(data), link
                return json.loads(data), link
        except HTTPError as error:
            self.observe_quota(error.headers)
            if missing and error.code == 404:
                return None, ""
            if (log or archive) and error.code == 302:
                # GitHub issues a temporary download URL. Never forward our token.
                location = error.headers.get("Location", "")
                if not location.startswith("https://"):
                    raise AttemptError("Missing Actions download redirect")
                try:
                    with self.client.open(Request(location), timeout=15) as stream:
                        data = stream.read(EVIDENCE_LIMIT + 1)
                    if len(data) > EVIDENCE_LIMIT:
                        raise AttemptError("Actions download exceeds evidence limit")
                    return (data if archive else data.decode("utf-8", "replace")), ""
                except (URLError, OSError, ValueError) as failure:
                    raise AttemptError("Actions evidence unavailable", "awaiting", True, time.time()+300) from failure
            if error.code == 429 or (error.code == 403 and (
                    error.headers.get("Retry-After") or error.headers.get("X-RateLimit-Remaining") == "0")):
                now = int(time.time())
                retry = error.headers.get("Retry-After", "")
                reset = error.headers.get("X-RateLimit-Reset", "")
                until = max(now + 300, now + int(retry) if retry.isdecimal() else 0,
                            int(reset) if reset.isdecimal() else 0)
                raise AttemptError("GitHub quota reached", "awaiting", True, until) from error
            if self.token and method == "GET" and suffix.startswith("/issues") and error.code == 403:
                # Preserve the existing public reader for endpoints outside the PR token's scope.
                return GitHub(self.target, admission=self.admission).get(suffix)
            if error.code in (401, 403, 404) or 300 <= error.code < 400:
                raise AttemptError(f"GitHub repository access returned HTTP {error.code}",
                                   "awaiting", True) from error
            raise AttemptError(f"GitHub {method} returned HTTP {error.code}", "awaiting", True,
                               int(time.time()) + 600 if error.code >= 500 else 0) from error
        except (URLError, OSError, ValueError) as error:
            raise AttemptError("GitHub temporarily unavailable", "awaiting", True,
                               int(time.time()) + 600) from error

    def pages(self, path):
        separator = "&" if "?" in path else "?"
        for page in range(1, 101):
            data, links = self.get(f"{path}{separator}per_page=100&page={page}")
            if not isinstance(data, list):
                raise AttemptError("Unexpected GitHub list response", systemic=True)
            yield from data
            if 'rel="next"' not in links:
                return
        raise AttemptError("GitHub pagination exceeded its bound", systemic=True)

    def verify(self):
        info, _ = self.get("")
        if (info.get("id"), info.get("full_name"), info.get("default_branch"),
                info.get("private")) != (self.target["repository_id"], self.repo, self.target["base_branch"], False):
            raise AttemptError("Unexpected GitHub repository identity", systemic=True)

    def issue(self, number, *, allow_pull=False):
        issue, _ = self.get(f"/issues/{number}")
        if (issue.get("number") != number or ("pull_request" in issue and not allow_pull)
                or issue.get("repository_url") != f"https://api.github.com/repos/{self.repo}"):
            raise AttemptError(f"Unexpected GitHub issue identity for #{number}", systemic=True)
        return issue


def revision(issue):
    return sha(json_bytes([issue["title"], issue.get("body") or ""]))


def fresh_after(history, current, notes=None, revision=None):
    """Bind a new grant to a recorded discontinuation, never to a retry."""
    last = history[-1]
    if last["status"] != "rejected" or not last.get("review_disposition") or "publication" in last:
        raise AttemptError("No discontinued attempt eligible for fresh approval")
    if current is not None:
        raise AttemptError("An execution approval already exists. Do not overwrite its authority.")
    binding = {"fresh_after": last["id"]}
    denied = [turn for record in history for turn in record.get("inference", ())
              if turn.get("classification") == "policy" and not turn.get("resolved")]
    if denied:
        # A protected, turn-specific clarification can permit a new intake only.
        # Never resolve, resume or change the old pending checkpoint.
        note = (notes or {}).get(last["id"], {})
        turn = (last.get("inference") or [{}])[-1]
        if not (len(denied) == 1 and denied[0] is turn and turn.get("outcome") == "failed"
                and turn.get("role") == "reviewer" and turn.get("writable") is False
                and (turn.get("error") or {}).get("codexErrorInfo") == "cyberPolicy"
                and note.get("scope") == "fresh-only" and note["issue"] == last["issue"]
                and note["attempt"] == turn["attempt"] == last["id"] and note["turn"] == turn["turn"]
                and note["denial_sha256"] == sha(json_bytes(turn))
                and note["revision"] == revision == last["approved"]["revision"]
                and turn["authorization"] == last["authorization_revision"] == sha(json_bytes(last["approved"]))):
            raise AttemptError("Unresolved policy denial. Fresh execution is not permitted.")
        binding["clarification_sha256"] = sha(json_bytes(note))
    elif last.get("progress", {}).get("pending"):
        raise AttemptError("Unreconciled pending turn. Fresh execution is not permitted.")
    return binding


def grant_attempt(history, grant):
    """A fresh grant has no execution checkpoint until its first admission."""
    if not history or grant.get("fresh_after") == history[-1]["id"]:
        return None
    return history[-1]


def occupies(record):
    if record["status"] in ("accepted", "superseded", "rejected"):
        return False
    if record["status"] in ("review-ready", workflow.DRAFT) or "publication" in record or record.get("parked_writer"):
        return True
    if record["approved"].get("scope_from_plan"):
        return "amendment" in record["progress"] or record["progress"]["stage"] not in ("intake", "plan")
    return (record["approved"].get("workflow") == workflow.AUTONOMOUS
            or (record["status"] in ACTIVE and record["approved"].get("workflow") != workflow.MODE))


def overlaps(paths, scope):
    return any(x == y or x.startswith(y + "/") or y.startswith(x + "/")
               for x in paths for y in scope)


def admission_wait(histories, approved, slot, capacity, scope=None):
    """Recheck under the ledger lock so two simultaneous polls cannot claim one issue."""
    if approved.get("workflow") == workflow.MODE:
        return None
    others = [h[-1] for n, h in histories.items() if int(n) != approved["issue"] and h]
    for other in others:
        if (other.get("slot", 0) == slot and other.get("approved", {}).get("workflow") == workflow.AUTONOMOUS
                and (occupies(other) or other["status"] in ACTIVE)):
            return "Worker already has an autonomous issue"
    if approved.get("scope_from_plan") and scope is None:
        return None  # Read-only discovery holds a worker, not a writer reservation.
    scope = scope or approved
    busy = [other for other in others if occupies(other)]
    if len(busy) >= capacity:
        return "Implementation backlog full"
    for other in busy:
        if workflow.AUTONOMOUS not in (approved.get("workflow"), other.get("approved", {}).get("workflow")):
            continue
        grant = workflow.scope(other) if "approved" in other else {}
        if (other["issue"] in map(int, scope["prerequisites"])
                or approved["issue"] in map(int, grant.get("prerequisites", {}))):
            return f"Prerequisite relationship with #{other['issue']}"
    return None


def shared_paths(histories, number, paths):
    """Share only issue numbers and intersecting paths, never another worker's checkout."""
    shared = {}
    for key, history in histories.items():
        if int(key) == number or not history:
            continue
        other = history[-1]
        if not occupies(other) and other["status"] != "plan-approved":
            continue
        scope = other.get("progress", {}).get("scope", other.get("approved", {}))
        files = scope.get("paths") or [row[2] for row in other.get("changed_files", [])]
        common = [path for path in paths if overlaps([path], files)]
        if common:
            shared[key] = common
    return shared


def check_paths(paths):
    if not isinstance(paths, list) or not paths or any(
            not isinstance(p, str) or not re.fullmatch(r"[a-zA-Z0-9._/-]+", p)
            or p.startswith(("/", ".github/workflows/"))
            or any(part in ("", ".", "..", ".git") for part in p.split("/")) for p in paths):
        raise AttemptError("Specify exact repository-relative editable files")


def check_commands(commands):
    if not isinstance(commands, list) or not 1 <= len(commands) <= 24:
        raise AttemptError("Approval requires at least one bounded local qualification command")
    for argv in commands:
        if (not isinstance(argv, list) or not argv or len(argv) > 64
                or not all(isinstance(arg, str) and 0 < len(arg) <= 4096 and "\0" not in arg for arg in argv)
                or argv[0] not in ("cargo", "make", "python3", "bash", "git")):
            raise AttemptError("Use literal argv arrays with an approved local executable")


def check_plan_scope(scope, number):
    check_paths(scope["paths"])
    for path in scope["paths"]:
        if set(path.split("/")) & {".github", ".aws", ".ssh", ".codex", ".agents", ".env", "auth.json"}:
            raise AttemptError("Sensitive changes require an owner decision")
    deps = scope["prerequisites"]
    if not isinstance(deps, list) or any(type(n) is not int or n <= 0 or n == number for n in deps):
        raise AttemptError("Prerequisites must identify other repository issues")
    check_commands(scope["commands"])
    workflow.check_indices(scope.get("baseline", []), scope["commands"])
    for argv in scope["commands"]:
        if not (argv[:2] == ["python3", "-I"] and len(argv) > 2
                or argv[0] == "cargo" and len(argv) > 1 and argv[1] in ("test", "check", "fmt", "clippy", "build")
                or argv[0] == "make" and len(argv) > 1
                and all(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_-]*", a) for a in argv[1:])):
            raise AttemptError("Use isolated python3 -I checks, local cargo checks or literal make targets")


def qualification_families(commands):
    return sorted({f"cargo {argv[1]}" if argv[0] == "cargo" else argv[0] for argv in commands})


def evidence_fresh(report, when):
    return all(item["selector"]["kind"] != "qualification"
               or 0 <= when - item["evidence"]["observed_at"] < 1800 for item in report["results"])


def qualification_evidence_key(binding):
    return binding["subject"], tuple(binding["families"]), binding.get("runner")


def current_evidence(reports, *, subject=None, families=None, dependencies=(), at):
    """Classify individual observations without rewriting or dropping receipt provenance."""
    decisions = {item["issue"]: item for item in dependencies}
    latest, entries = {}, {}
    for job, report in reports:
        binding = job["binding"]
        digest = job["receipt"]["sha256"]
        for index, item in enumerate(report["results"]):
            evidence = item["evidence"]
            ref = (digest, index)
            qualification = item["selector"]["kind"] == "qualification"
            entries[ref] = "historical"
            if qualification and families is not None and (subject != binding["subject"] or families != binding["families"]):
                continue
            key = (("qualification", qualification_evidence_key(binding)) if qualification
                   else ("prerequisite", json_bytes(item["selector"])))
            observed = evidence.get("observed_at", report.get("collected_at", 0))
            rank = (observed, binding["after_ordinal"], digest)
            if key not in latest or rank > latest[key][0]:
                latest[key] = (rank, ref, item)
            entries[ref] = "superseded"
    seen_issues = set()
    for _, ref, item in sorted(latest.values(), key=lambda entry: (entry[0], entry[1]), reverse=True):
        evidence = item["evidence"]
        if item["selector"]["kind"] == "qualification":
            entries[ref] = "current" if 0 <= at - evidence["observed_at"] < 1800 else "expired"
        else:
            issue = evidence.get("issue")
            if issue is not None and issue in seen_issues:
                continue
            seen_issues.add(issue)
            current = decisions.get(issue)
            entries[ref] = ("superseded" if current and any(
                current.get(key) != evidence.get(key) for key in ("state", "pr", "integration_commit")) else "current")
    return entries


def unresolved_evidence(job, report, verified_qualification):
    return [item for item in report["results"]
            if (job["origin"] == "legacy" or item["selector"]["kind"] == "qualification")
            and item["evidence"]["result"] not in ("observed", "integrated", "open")
            and not (item["selector"]["kind"] == "qualification"
                     and qualification_evidence_key(job["binding"]) in verified_qualification)]


def retained_prerequisites(reports):
    return {item["evidence"]["issue"] for job, report in reports if job["origin"] == "legacy"
            for item in report["results"] if item["selector"]["kind"] == "prerequisite"
            and item["evidence"]["result"] in ("integrated", "open")}


def owner_decision_checkpoint(record):
    p = record.get("progress", {})
    stage, status = p.get("stage"), record["status"]
    if status == "awaiting":
        return "question"
    if status == "blocked":
        if "publication" in record and record.get("reason") == workflow.exhausted("plan"):
            return "hosted"
        if (stage in ("intake", "plan", "implementation", "architecture")
                and record.get("reason") == workflow.exhausted(stage)):
            return "exhausted"
    return None


def test_inventory(receipt, output):
    """Compare named Rust results with libtest's own totals, never declarations."""
    if sha(output) != receipt["sha256"]:
        raise AttemptError("Qualification log digest changed")
    text = output.decode(errors="replace")
    # With uncaptured output libtest can print diagnostics between the name
    # and a standalone result. Never pair a result across tests or suites.
    uncaptured = any(arg in ("--nocapture", "--no-capture") for arg in receipt["argv"])
    tests, pending = [], None
    error = f"Incomplete or contradictory test inventory in {receipt['log']}"
    for line in text.splitlines():
        start = re.fullmatch(r"test (.+?) \.\.\. (.*)", line)
        if start:
            if pending is not None:
                raise AttemptError(error)
            pending, line = start.groups()
        if pending is not None:
            result = re.fullmatch(r"(ok|FAILED|ignored)(?:, .*)?", line)
            if result:
                tests.append((pending, result[1]))
                pending = None
            elif not uncaptured or line.startswith("test result:"):
                raise AttemptError(error)
        elif uncaptured and line in ("ok", "FAILED", "ignored"):
            raise AttemptError(error)
    if pending is not None:
        raise AttemptError(error)
    summaries = re.findall(r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;", text, re.M)
    counts = [sum(int(row[i]) for row in summaries) for i in (1, 2, 3)]
    if (tests or summaries or receipt["argv"][:2] == ["cargo", "test"]) and (
            not sum(counts[:2]) or len(dict(tests)) != len(tests)
            or counts != [sum(v == status for _, v in tests) for status in ("ok", "FAILED", "ignored")]
            or any((row[0] == "FAILED") != bool(int(row[2])) for row in summaries)
            or bool(receipt["status"]) != bool(counts[1])):
        raise AttemptError(error)
    return dict(passed=counts[0], failed=counts[1], ignored=counts[2], tests=dict(tests))


def save_report(folder, name, report):
    raw = json_bytes(report)
    if (folder / name).exists():
        if private_read(folder / name, AUTHORITY_UID) != raw:
            raise AttemptError(f"Refusing to overwrite {name}")
    else:
        atomic(folder / name, raw)
    return dict(file=name, sha256=sha(raw))


def read_report(folder, ref, read=None):
    raw = (read or private_read)(folder / ref["file"], AUTHORITY_UID)
    if sha(raw) != ref["sha256"]:
        raise AttemptError("Protected qualification report changed")
    return json.loads(raw)


def check_amendment(record, answers, proposed):
    p = record["progress"]
    change = p["amendment"]
    old = answers[change["plan"]]["scope"]
    if change["path"]:
        decision = p["owner_answers"][-1]
        commands = old["commands"] + ([decision["amend_command"]] if "amend_command" in decision else [])
        if (decision.get("amend_path") != change["path"]
                or decision["binding"]["sha256"] != p["turns"][change["trigger"]]["sha256"]
                or decision["binding"]["amendment"]["plan"] != p["turns"][change["plan"]]["sha256"]
                or decision["binding"]["candidate_sha256"] != sha(json_bytes(p["candidate"]))
                or proposed != dict(old, paths=old["paths"] + [change["path"]], commands=commands)):
            raise AttemptError("Amend only the owner-authorized path and checks")
    elif not workflow.execution_policy(record).get("plan_amendments"):
        raise AttemptError("No standing plan amendment authority")
    paths = set(proposed["paths"])
    if (len(paths) != len(proposed["paths"]) or proposed["prerequisites"] != old["prerequisites"]
            or not set(old.get("baseline", [])).issubset(proposed.get("baseline", []))
            or not paths.issuperset(change.get("integration_paths", []))
            or proposed["commands"][:len(old["commands"])] != old["commands"]
            or any(row[2] not in paths for row in p.get("candidate", {}).get("changed_files", []))
            or (paths == set(old["paths"]) and proposed["commands"] == old["commands"]
                and set(old.get("baseline", [])) == set(proposed.get("baseline", [])))):
        raise AttemptError("Amend exact paths or append checks. Preserve candidate files, prerequisites and checks")


def approval(data):
    if not isinstance(data, dict):
        raise AttemptError("Approval must be a JSON object")
    number = data.get("issue")
    if type(number) is not int or number < 1:
        raise AttemptError("An exact positive issue number is required")
    if data.get("workflow") == workflow.PUBLISH:
        if (set(data) != {"issue", "workflow", "configuration", "draft_attempt", "source_tree",
                          "candidate_sha256", "automatic_reload_disabled", "hosted_corrections"}
                or data["automatic_reload_disabled"] is not True
                or type(data["hosted_corrections"]) is not int or data["hosted_corrections"] < 0
                or not all(isinstance(data[k], str) for k in
                           ("draft_attempt", "configuration", "candidate_sha256", "source_tree"))
                or not OID.fullmatch(data["source_tree"])
                or not all(re.fullmatch(r"[a-f0-9]{64}", data[k]) for k in ("configuration", "candidate_sha256"))):
            raise AttemptError("Publication requires a pinned draft, configuration and correction limit")
        return data
    if (not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,64}", data.get("slug", ""))
            or not re.fullmatch(r"[0-9a-f]{64}", data.get("revision", ""))):
        raise AttemptError("Approval requires a branch slug and a SHA-256 requirements revision")
    delegated = data.get("workflow") == workflow.AUTONOMOUS and data.get("scope_from_plan") is True
    prerequisites = {} if delegated else data.get("prerequisites")
    if not isinstance(prerequisites, dict):
        raise AttemptError("List prerequisites explicitly, including an empty object")
    for issue, pr in prerequisites.items():
        if not issue.isdecimal() or int(issue) in (0, number) or type(pr) is not int or pr < 1:
            raise AttemptError("Prerequisites map issue numbers to accepted PR numbers")
    mode = data.get("workflow")
    if data.keys() & {"workflow", "configuration", "automatic_reload_disabled", "plan_attempt", "plan_sha256"}:
        fields = {"workflow", "issue", "revision", "slug", "prerequisites", "configuration",
                  "automatic_reload_disabled"}
        if mode == workflow.AUTONOMOUS and "fresh_after" in data:
            if not isinstance(data["fresh_after"], str) or not re.fullmatch(
                    rf"{number}-[1-9]\d*-[0-9a-f]{{8}}", data["fresh_after"]):
                raise AttemptError("Specify the exact discontinued attempt")
            fields.add("fresh_after")
            if "clarification_sha256" in data:
                fields.add("clarification_sha256")
        if (data.get("automatic_reload_disabled") is not True
                or not isinstance(data.get("configuration"), str)
                or not re.fullmatch(r"[a-f0-9]{64}", data["configuration"])):
            raise AttemptError("Workflow approval requires configuration digest and automatic reload disabled")
        if mode == workflow.MODE and set(data) == fields:
            return data
        expected = fields | {"base", "commands", "remaining"}
        if mode == workflow.AUTONOMOUS:
            if (type(data.get("reopen_for_ci", False)) is not bool
                    or not isinstance(data.get("base"), str) or not OID.fullmatch(data["base"])
                    or type(data.get("hosted_corrections")) is not int or data["hosted_corrections"] < 0):
                raise AttemptError("Autonomous approval requires pinned master and hosted budget")
            if delegated:
                expected = (fields - {"prerequisites"}) | {"base", "scope_from_plan", "hosted_corrections", "reopen_for_ci"}
                if data.get("plan_amendments", True) is not True or set(data) - {"plan_amendments"} != expected:
                    raise AttemptError("Only the independently approved plan can supply engineering details")
                return data
            if set(data) - {"ignored_inputs", "reopen_for_ci"} != expected | {"paths", "hosted_corrections"}:
                raise AttemptError("Missing or unexpected fixed scope fields")
            check_paths(data["paths"])
        elif (mode != workflow.CONTINUE or set(data) - {"ignored_inputs"} != expected | {"plan_attempt", "plan_sha256"}
                or not all(isinstance(data[k], str) for k in ("plan_attempt", "plan_sha256", "base"))
                or not re.fullmatch(rf"{number}-[1-9]\d*-[0-9a-f]{{8}}", data["plan_attempt"])
                or not re.fullmatch(r"[a-f0-9]{64}", data["plan_sha256"])
                or not OID.fullmatch(data["base"])):
            raise AttemptError("Use intake-plan without commands or a pinned implement-review continuation")
    commands = data.get("commands")
    check_commands(commands)
    remaining = data.get("remaining")
    if not isinstance(remaining, list) or not all(isinstance(gate, str) and gate.strip() for gate in remaining):
        raise AttemptError("List remaining hosted and operator qualification gates explicitly")
    extra = data.get("ignored_inputs", [])
    if not isinstance(extra, list) or not all(
        isinstance(name, str) and name and "\0" not in name
        and not PurePosixPath(name).is_absolute() and ".." not in PurePosixPath(name).parts
        and not set(PurePosixPath(name).parts) & {".git", ".aws", ".ssh", ".codex", ".env", "auth.json"}
        for name in extra
    ):
        raise AttemptError("Ignored reproduction inputs require safe, explicit relative paths")
    if mode in (workflow.CONTINUE, workflow.AUTONOMOUS):
        return dict(data, ignored_inputs=extra)
    return {"issue": number, "slug": data["slug"], "revision": data["revision"], "commands": commands,
            "prerequisites": prerequisites, "remaining": remaining, "ignored_inputs": extra}


def cgroup(*, service=True):
    scope = Path("/proc/self/cgroup").read_text().strip().removeprefix("0::")
    if not scope.startswith("/") or service and (not scope.startswith("/user.slice/") or not scope.endswith(".service")):
        raise AttemptError("HS5 requires a service in the engineering slice", systemic=True)
    return Path("/sys/fs/cgroup") / scope.lstrip("/")


class Host:
    slot = 0

    def __init__(self):
        self.account = pwd.getpwnam("holy-engineer")
        self.home = Path(self.account.pw_dir)
        self.workspace = self.home / "hs5-worktrees"
        self.canonical = self.home / "hs5-source"
        self.scope = None
        self.config = json.loads(private_read(SETTINGS, 0))
        self.ledger = Ledger(STATE, ANCHOR, self.storage)
        self.github = GitHub(self.target, admission=self.workload)
        self.platform = Runner({"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
        self.rust = self.home / ".local/share/rust-proxies/bin"
        dirs = {
            "HOME": str(self.home), "SHELL": "/bin/bash", "PATH": f"{self.rust}:/usr/bin:/bin",
            "LC_ALL": "C.UTF-8", "CODEX_HOME": str(self.home / ".codex"),
            "CODEX_SQLITE_HOME": str(self.home / ".codex"), "CARGO_HOME": str(self.home / ".cargo"),
            "RUSTUP_HOME": str(self.home / ".rustup"), "TMPDIR": str(self.home / ".cache/tmp"),
            "CARGO_BUILD_JOBS": "1", "CLIPPY_JOBS": "1", "RUST_TEST_THREADS": "1",
            "CARGO_NET_OFFLINE": "true", "RUSTUP_AUTO_INSTALL": "0", "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
        }
        self.worker = Runner(dirs, self.account.pw_uid, self.account.pw_gid, self.members)

    @property
    def target(self):
        return workflow.validate_target(self.config.get("target"))

    @property
    def repo(self):
        return self.target["repository"]

    @property
    def base_branch(self):
        return self.target["base_branch"]

    def storage(self):
        if self.platform.run([GUARD, "--check"], "/", check=False, timeout=10)[0]:
            raise AttemptError("Verified encrypted Volume is unavailable", systemic=True)
        safe_directory(STATE, 0)
        safe_directory(ANCHOR, 0)
        if STATE.stat().st_dev != MOUNT.stat().st_dev:
            raise AttemptError("HS5 state is outside the verified Volume", systemic=True)

    def in_slice(self):
        scope = cgroup()
        uid = self.account.pw_uid
        if scope.parent.name not in (f"user-{uid}.slice", f"user-{uid}-hs5.slice"):
            raise AttemptError("HS5 writer is outside the engineering slice", systemic=True)
        return scope

    def members(self):
        if not self.scope:
            return ()
        if (self.scope / "cgroup.subtree_control").read_text().strip() and any(
                child.is_dir() for child in self.scope.iterdir()):
            raise AttemptError("Unexpected delegated HS5 process cgroup", systemic=True)
        return tuple(int(pid) for pid in (self.scope / "cgroup.procs").read_text().split()
                     if int(pid) != os.getpid())

    def other_work(self):
        """Refuse visible manual Codex and build work outside our supervised unit."""
        own = {os.getpid(), *self.members()}
        if self.scope:
            peer = self.scope.with_name(UNIT if self.slot else PEER)
            try:
                own.update(map(int, (peer / "cgroup.procs").read_text().split()))
            except FileNotFoundError:
                pass
        for entry in Path("/proc").iterdir():
            if not entry.name.isdecimal() or int(entry.name) in own:
                continue
            try:
                if entry.stat().st_uid != self.account.pw_uid:
                    continue
                name = (entry / "comm").read_text().strip()
                if re.match(r"^(codex($|-)|cargo($|-)|rustc$|rustdoc$|clippy-driver$)", name):
                    if self.scope:
                        location = (entry / "cgroup").read_text().strip().removeprefix("0::")
                        if Path("/sys/fs/cgroup") / location.lstrip("/") in (self.scope, peer):
                            continue
                    return True
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                continue
        return False

    def health(self):
        self.storage()
        if os.statvfs(STATE).f_bavail * os.statvfs(STATE).f_frsize < self.config["free_gib"] * 2**30:
            raise AttemptError("Encrypted Volume has insufficient free space", systemic=True)
        if len(Path("/proc/swaps").read_text().splitlines()) > 1:
            raise AttemptError("Swap is enabled on the engineering host", systemic=True)
        try:
            backup = private_read(MOUNT / ".holy-backup/last-success", 0, 1024).split()
        except OSError as error:
            raise AttemptError("HS4 backup is unhealthy", systemic=True) from error
        if (len(backup) != 3 or not backup[0].isdigit() or not re.fullmatch(rb"[0-9a-f]{64}", backup[1])
                or not 0 <= time.time() - int(backup[0]) <= 5400
                or self.platform.run([SYSTEMCTL, "is-active", "--quiet", "holy-backup.timer"], "/",
                                     check=False)[0]
                or self.platform.run([SYSTEMCTL, "show", "-p", "Result", "--value",
                                      "holy-backup.service"], "/")[1].strip() != b"success"):
            raise AttemptError("HS4 backup is unhealthy", systemic=True)
    def require_idle(self):
        if self.members() or self.other_work():
            raise AttemptError("Engineering workload already exists", "awaiting")

    def resource_sample(self):
        return memory_snapshot(self.scope or getattr(self, "_diagnostic_scope", None))

    @staticmethod
    def process_start(pid):
        try:
            stat_fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
            return stat_fields[19] if stat_fields[0] != "Z" else None
        except FileNotFoundError:
            return None

    def resource_identity(self):
        return dict(boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                    pid=os.getpid(), start=self.process_start(os.getpid()),
                    scope=str(self.scope or getattr(self, "_diagnostic_scope", "") or ""))

    @contextmanager
    def resource_state(self, boot, operation, category):
        # This lock protects a few local reads and a small replace. No ledger,
        # external I/O, subprocess, or qualification lock acquisition inside it.
        with os.fdopen(os.open(STATE / ".admission-lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
                               0o600), "rb") as lock:
            try:
                ledger_lock(lock, fcntl.LOCK_EX, 1)
            except AttemptError as error:
                raise ResourceWait(operation, category, "reserved", "Resource admission coordination is busy") from error
            path = STATE / ".admission"
            try:
                data = json.loads(private_read(path, AUTHORITY_UID, 32768))
            except FileNotFoundError:
                data = {}
            if data.get("boot") != boot:
                data = dict(boot=boot, claims={}, waiters={}, events={}, stalled={})
            previous = json_bytes(data)
            try:
                yield data
            finally:
                raw = json_bytes(data)
                if raw != previous:
                    atomic(path, raw)

    def claim_alive(self, owner, identity):
        if "monitor" in owner:
            return (owner["monitor_start"] is not None
                    and self.process_start(owner["monitor"]) == owner["monitor_start"])
        if self.process_start(owner["pid"]) == owner["start"] and owner["start"] is not None:
            return True
        if not owner["scope"]:
            return False
        try:
            group = Path(owner["scope"])
            if owner["scope"] != identity["scope"]:
                return "populated 1" in (group / "cgroup.events").read_text().splitlines()
            return bool(self.members())
        except FileNotFoundError:
            return False

    def reconcile_startup_claims(self):
        if not self.scope or getattr(self, "_claims_reconciled", False):
            return
        identity = self.resource_identity()
        with self.resource_state(identity["boot"], "reconcile startup claims", "metadata") as state:
            state["claims"] = {key: claim for key, claim in state["claims"].items()
                               if self.claim_alive(claim["owner"], identity)}
        self._claims_reconciled = True

    def claim_charge(self, owner):
        """Only sample the dedicated, live worker leaf. Shared growth proves nothing."""
        scope = Path(owner["scope"])
        if scope.name not in (UNIT, PEER) or self.process_start(owner["pid"]) != owner["start"]:
            return None
        try:
            identity = scope.stat()
            members = sorted(int(pid) for pid in (scope / "cgroup.procs").read_text().split())
            if owner["pid"] not in members:
                return None
            anon = int(dict(line.split() for line in (scope / "memory.stat").read_text().splitlines())["anon"])
            if anon < 0:
                return None
            def resident(pid):
                stats = Path(f"/proc/{pid}/status").read_text()
                return int(re.search(r"(?m)^RssAnon:\s+(\d+) kB$", stats)[1]) * 1024

            processes = [[pid, self.process_start(pid)] for pid in members]
            controller = resident(owner["pid"])
            child = max((resident(pid) for pid in members if pid != owner["pid"]), default=0)
            return [identity.st_dev, identity.st_ino, processes, anon, controller, child]
        except (OSError, KeyError, TypeError, ValueError):
            return None

    def outstanding_claims(self, claims, before, scopes):
        """Bracket headroom reads. Unsupported, ambiguous or changing charge earns zero credit."""
        remaining = {}
        for key, entry in claims.items():
            owner = entry["owner"]
            original = entry.get("charge")
            prior = before.get(key)
            credit = 0
            if (prior and original and prior[:2] == original[:2]
                    and prior == self.claim_charge(owner) and prior[4] == original[4]):
                credit = min(max(0, prior[3] - original[3]), prior[5])
            outstanding = max(0, entry["bytes"] - credit) + entry.get("coordination", 0)
            for scope in (None, *(scope for scope in entry["scopes"] if scope in scopes)):
                remaining[scope] = remaining.get(scope, 0) + outstanding
        return remaining

    @contextmanager
    def workload(self, operation, category, *, check_only=False, background=False):
        held = None if background else getattr(self, "_workload", None)
        if held and (category == "metadata" or category == held or category == "bounded" and held in WORKLOAD_CLASSES
                     or held == "qualification" and category == "git"):
            yield
            return
        if category in WORKLOAD_CLASSES:
            self.health()
        if not background and (record := getattr(self, "_progressing", None)):
            wait = self.pending_wait(record)
            if (wait and wait["operation"] == operation and wait["category"] == category
                    and wait["next_at"] > time.time()):
                raise ResourceWait(operation, category, wait["code"], wait["reason"], wait["observation"],
                                   scope=wait.get("scope", "worker"))
        if category != "metadata":
            self.require_idle()
        identity = self.resource_identity()
        root_claim = str(identity["pid"])
        if background:
            monitor = get_native_id()
            identity.update(monitor=monitor, monitor_start=self.process_start(monitor))
        claim = (f"{root_claim}:monitor:{monitor}" if background else
                 f"{root_claim}:{secrets.token_hex(4)}" if held else root_claim)
        slot = str(self.slot)
        with self.resource_state(identity["boot"], operation, category) as state:
            state["claims"] = {key: value for key, value in state["claims"].items()
                               if self.claim_alive(value["owner"], identity)}
            claims = state["claims"]
            for key, entry in list(claims.items()):
                if key.split(":")[0] == root_claim and ":monitor:" not in key and not held and not background:
                    if entry["owner"] != identity or self.members():
                        raise ResourceWait(operation, category, "reserved", "Previous supervised workload has not exited")
                    claims.pop(key)  # The idle check proved cleanup after a contended release.
            counts = {}
            for entry in claims.values():
                scope = entry["owner"]["scope"]
                counts[scope] = counts.get(scope, 0) + 1
            before = {key: self.claim_charge(entry["owner"]) for key, entry in claims.items()
                      if entry.get("charge") and counts[entry["owner"]["scope"]] == 1}
            starting_charge = self.claim_charge(identity) if category != "metadata" and not held else None
            try:
                snapshot = self.resource_sample()
            except (OSError, KeyError, TypeError, ValueError):
                snapshot = None
            try:
                profiles = workload_profiles(self.config.get("workload_memory_mib", {}))
            except ValueError as error:
                raise ResourceWait(operation, category, "configuration", str(error)) from error
            groups = snapshot["groups"] if snapshot else {}
            outstanding = self.outstanding_claims(claims, before, groups)
            now = time.monotonic()
            interval = max(60, self.config["poll_seconds"])
            pressured = set()
            if snapshot:
                signals = {name: row.get("pressure") for name, row in groups.items()}
                signals["host"] = snapshot.get("pressure")
                for name, full in signals.items():
                    scope = "worker" if name == identity["scope"] else "host" if name == "host" else "shared"
                    if full:
                        first = state["stalled"].setdefault(name, now)
                        if now - first >= interval:
                            pressured.add(scope)
                    else:
                        state["stalled"].pop(name, None)
                    if name in groups and (self.scope or name != identity["scope"]):
                        events = groups[name].get("local_events", groups[name].get("events", {}))
                        count = events.get("oom", 0) + events.get("oom_kill", 0)
                        previous, until = state["events"].get(name, (count, 0))
                        if count > previous:
                            until = now + interval
                        if count != previous or until:
                            state["events"][name] = [count, until if until > now else 0]
                        elif name not in state["events"]:
                            state["events"][name] = [count, 0]
                        if now < until:
                            pressured.add(scope)
            intensive = category in WORKLOAD_CLASSES
            exclusive = any(entry["owner"] != identity and entry["kind"] in WORKLOAD_CLASSES and
                            (entry["unprofiled"] or category not in profiles) for entry in claims.values())
            try:
                demand, unprofiled = memory_decision(snapshot, category, operation,
                                                      self.config.get("available_mib", 3072) * MIB,
                                                      profiles, outstanding, exclusive=exclusive,
                                                      pressure=next((s for s in ("host", "shared", "worker")
                                                                     if s in pressured), False),
                                                      local_scope=identity["scope"])
                waiters = state["waiters"]
                for key in list(waiters):
                    if waiters[key]["expires"] <= now:
                        del waiters[key]
                other = next((value for key, value in waiters.items() if key != slot), None)
                own = waiters.get(slot)
                if intensive and other and (not own or other["first"] < own["first"]):
                    # Preserve one poll opportunity for the older eligible worker.
                    raise ResourceWait(operation, category, "fairness", "Older worker has the next admission opportunity")
            except ResourceWait as error:
                if intensive:
                    waiters = state["waiters"]
                    if error.details["code"] in ("reserved", "fairness"):
                        first = waiters.get(slot, {}).get("first", now)
                        waiters[slot] = dict(first=first, expires=now + 2 * interval)
                    else:
                        waiters.pop(slot, None)
                raise
            if not check_only:
                if intensive:
                    state["waiters"].pop(slot, None)
                claims[claim] = dict(owner=identity, kind=category, bytes=demand, unprofiled=unprofiled,
                                     coordination=COORDINATION_MEMORY if category != "metadata" else 0,
                                     scopes=list(groups), charge=starting_charge)
        if check_only:
            yield
            return
        if not background:
            self._workload = category
        try:
            yield
            if not background and operation != "read or update GitHub metadata":
                self.resource_resumed(operation, category)
        finally:
            if not background:
                self._workload = held
            if category == "metadata" or not self.members():
                try:
                    with self.resource_state(identity["boot"], operation, category) as state:
                        state["claims"].pop(claim, None)
                except ResourceWait:
                    pass  # The next idle acquisition, or a peer after exit, reconciles it.

    def bounded_operation(self, operation, run):
        held = getattr(self, "_workload", None)
        if held in WORKLOAD_CLASSES or held == "bounded" and self.worker.bounded:
            return run()
        record = getattr(self, "_progressing", None)
        if record:
            with self.ledger.transaction() as state:
                wait = state.get("resource_waits", {}).get(str(record["issue"]))
            if (wait and wait["identity"] == record["id"] and wait["operation"] == operation
                    and wait["category"] == "git" and not wait.get("recovery_at")):
                with self.workload(operation, "git"):
                    return run()
        try:
            with self.workload(operation, "bounded"):
                old = self.worker.bounded
                self.worker.bounded = True
                try:
                    return run()
                finally:
                    self.worker.bounded = old
        except BoundedLimit:
            with self.workload(operation, "git"):
                return run()

    @contextmanager
    def qualification_phase(self, operation, tick):
        if getattr(self, "_qualification", False):
            yield
            return
        with qualification_lock(tick, wait=False) as acquired:
            if not acquired:
                raise ResourceWait(operation, "qualification", "qualification_busy",
                                   "Qualification runner busy. Work will resume automatically.")
            with self.workload(operation, "qualification"):
                self._qualification = True
                try:
                    yield
                finally:
                    self._qualification = False

    @contextmanager
    def progressing(self, record):
        previous = getattr(self, "_progressing", None)
        self._progressing = record
        try:
            yield
        finally:
            self._progressing = previous

    def schedule_wait(self, state, number, error, record=None):
        now = time.time()
        issue = str(number)
        waits = state.setdefault("resource_waits", {})
        details = dict(error.details)
        worker = record.get("slot", 0) if record else self.slot
        local = details.get("scope") == "worker"
        key = f"{issue}/{worker}" if not record and local else issue
        if local:
            details["worker"] = worker
        current = waits.get(key, {})
        grant_identity = sha(json_bytes(state["approvals"][issue]))
        identity = record["id"] if record else grant_identity
        same = (current.get("identity") == identity and current.get("operation") == details["operation"]
                and current.get("category") == details["category"]
                and current.get("grant_identity", grant_identity) == grant_identity
                and current.get("recovery_at") is None)
        if same and now < current["next_at"]:
            return
        if current and not same:
            self.retire_resource_wait(state, key, now)
        first = current["first_at"] if same else now
        entry = dict(details, identity=identity, grant_identity=grant_identity, first_at=first, last_at=now,
                     count=current["count"] + 1 if same else 1, next_at=now + self.config["poll_seconds"])
        if same and current.get("prolonged_at"):
            entry["prolonged_at"] = current["prolonged_at"]
        elif now - first >= 3600 and entry["count"] >= 3:
            entry["prolonged_at"] = now
        waits[key] = entry
        already_notified = any(other.get("identity") == identity and other.get("prolonged_at")
                               and not other.get("recovery_at") for name in (issue, f"{issue}/0", f"{issue}/1")
                               if name != key and (other := waits.get(name)))
        return "prolonged_at" in entry and not (same and current.get("prolonged_at") or already_notified)

    @staticmethod
    def retire_resource_wait(state, key, now):
        wait = state["resource_waits"].pop(key)
        history = state.setdefault("resource_wait_history", {})
        history[key] = [*history.get(key, [])[-3:], dict(wait, retired_at=now)]

    def retire_superseded_hosted_wait(self, record, execution):
        wait = self.pending_wait(record)
        if not wait or wait["operation"] not in ("prepare hosted evidence", "premerge independent review"):
            return
        previous = record["publication"].get("observed_ci")
        if not isinstance(previous, dict) or not execution:
            return
        same = all(execution.get(field) == previous.get(field) for field in
                   ("workflow_id", "run", "attempt", "check_suite", "head", "base"))
        if same and (not execution.get("verified") or execution["verified"] == previous):
            return
        key = str(record["issue"])
        with self.ledger.transaction(write=True) as state:
            current = self.workflow_record(state, record)
            saved = state.get("resource_waits", {}).get(key)
            if (saved and saved["identity"] == record["id"] and saved["first_at"] == wait["first_at"]
                    and current["publication"].get("observed_ci") == previous):
                self.retire_resource_wait(state, key, time.time())

    def pending_wait(self, record):
        with self.ledger.transaction() as state:
            wait = resource_wait_view(state, str(record["issue"]))
        return wait if wait and not wait.get("recovery_at") else None

    def check_parked_operation(self, record):
        wait = self.pending_wait(record)
        if not wait:
            return
        category, operation = wait["category"], wait["operation"]
        if category == "qualification":
            with qualification_lock(lambda: None, wait=False) as acquired:
                if not acquired:
                    raise ResourceWait(operation, category, "qualification_busy",
                                       "Qualification runner busy. Work will resume automatically.")
                with self.workload(operation, category, check_only=True):
                    pass
        else:
            with self.workload(operation, category, check_only=True):
                pass

    @staticmethod
    def notify_resource_wait(number):
        print(f"Issue #{number} has a prolonged resource wait. Use holy inspect {number}.", flush=True)

    def queue_resource_wait(self, error, entries, histories):
        notices = []
        with self.ledger.transaction(write=True) as state:
            for number, grant in entries:
                key = str(number)
                history = state["attempts"].get(key, [])
                if state["approvals"].get(key) == grant and history == histories.get(key, []):
                    record = grant_attempt(history, grant)
                    if self.schedule_wait(state, number, error, record):
                        notices.append(number)
        for number in notices:
            self.notify_resource_wait(number)

    def defer(self, record, error, *, publication_path=False):
        key = str(record["issue"])
        with self.ledger.transaction(write=True) as state:
            current = state["attempts"][key][-1]
            if current["id"] != record["id"]:
                return
            invalid = current.get("cancel") or state["approvals"].get(key) != record["approved"]
            prolonged = False if invalid else self.schedule_wait(state, record["issue"], error, current)
            status = current["status"]
            if status in ACTIVE:
                # The saved progress is authoritative. A phase may have computed
                # the next step in memory before finding it cannot be admitted.
                budget = {"running": "implementation_left", "qualifying": "qualification_left"}.get(status)
                started = current.pop("phase_started", None)
                if budget and started is not None:
                    current[budget] = max(0, current[budget] - max(0, time.time() - started))
                hosted = publication_path or current.get("resume_hosted")
                current["status"] = publication.CI if hosted and "publication" in current else "answered"
                if not invalid and (current.get("legacy_output") or current.get("thread")
                                    and current.get("progress", {}).get("stage") not in ("intake", "plan")):
                    current["parked_writer"] = True
                current["reason"] = str(error)
                if invalid:
                    current.update(status="cancelled" if current.get("cancel") else "awaiting",
                                   reason="Attempt cancelled" if current.get("cancel") else "Authorization withdrawn")
            elif error.details["code"] == "qualification_busy" and not invalid:
                current["reason"] = str(error)
            record.update(current)
        if prolonged:
            self.notify_resource_wait(key)

    def resource_resumed(self, operation, category):
        record = getattr(self, "_progressing", None)
        if not record:
            return
        key = str(record["issue"])
        with self.ledger.transaction() as state:
            wait = state.get("resource_waits", {}).get(key)
        if (not wait or wait["operation"] != operation or wait["category"] != category
                or wait["identity"] != record["id"] or wait.get("recovery_at")):
            return
        with self.ledger.transaction(write=True) as state:
            current = state["attempts"][key][-1]
            if (state.get("resource_waits", {}).get(key) == wait and current["id"] == record["id"]
                    and not current.get("cancel") and state["approvals"].get(key) == record["approved"]
                    and (current["status"] not in RETRIABLE or current.get("legacy_history_pending")
                         or current.get("draft_pending") or current.get("retry_requested")
                         or publication.invalidated_closeout(current))
                    and not (state["paused"] or state["hold"] or state["manual"])):
                wait["recovery_at"] = time.time()
                state["resource_waits"][key] = wait
        if wait.get("prolonged_at") and wait.get("recovery_at"):
            print(f"Issue #{key} resumed after a resource wait.", flush=True)

    def diagnostics(self):
        """Check storage and admission without sending a turn or refreshing login."""
        report = {}
        try:
            self.health()
            report["resources_and_backup"] = "ok"
        except (AttemptError, OSError) as error:
            report["resources_and_backup"] = str(error) if isinstance(error, AttemptError) else "Infrastructure read failed"
        try:
            volume = os.statvfs(STATE)
            report["encrypted_free_gib"] = volume.f_bavail * volume.f_frsize // 2**30
            report["last_backup"] = int(private_read(MOUNT / ".holy-backup/last-success", 0, 1024).split()[0])
        except (AttemptError, OSError, IndexError, ValueError):
            pass
        try:
            sample = self.resource_sample()
            report["available_mib"] = sample["available"] // MIB
            report["host_memory_pressure"] = sample.get("pressure")
            report["worker_memory"], sample = self.worker_memory(sample)
        except (OSError, ValueError, KeyError):
            report["available_mib"] = None
            sample = None
        report["intensive_floor_mib"] = self.config.get("available_mib", 3072)
        report["admission"] = {}
        for category in ("metadata", "bounded", "agent", "qualification", "git"):
            try:
                memory_decision(sample, category, "health assessment", report["intensive_floor_mib"] * MIB,
                                workload_profiles(self.config.get("workload_memory_mib", {})), {})
                report["admission"][category] = {"headroom_sufficient": True}
            except ResourceWait as error:
                report["admission"][category] = dict(error.details, headroom_sufficient=False)
            except ValueError as error:
                report["admission"][category] = {"headroom_sufficient": False, "reason": str(error)}
        if report["resources_and_backup"] != "ok":
            report.update(github="Infrastructure verification failed", codex="Infrastructure verification failed")
            return report
        try:
            with self.workload("verify GitHub credentials", "metadata"):
                self.publisher().verify()
            report["github"] = "repository verified"
        except (AttemptError, ResourceWait) as error:
            report["github"] = str(error)
        try:
            with execution_lock(), self.workload("verify Codex account", "agent"):
                self.launchers()
                config = self.workflow_config()
                server = self.app(self.home, time.monotonic()+75, lambda: None, lambda _: None, role="reviewer")
                try:
                    server.initialize(experimental=True)
                    server.check_subscriptions(workflow.configured_roles(config))
                    report["codex"] = "ChatGPT, both roles, included allowance and zero credits verified"
                finally:
                    server.close()
        except (AttemptError, ResourceWait) as error:
            report["codex"] = str(error)
        return report

    def worker_memory(self, fallback):
        root = Path("/sys/fs/cgroup")
        parent = root / "user.slice" / f"user-{self.account.pw_uid}.slice"
        shared = parent / f"user-{self.account.pw_uid}-hs5.slice"
        groups = {}
        samples = []
        for label, scope in (("primary", shared / UNIT), ("peer", shared / PEER), ("shared", shared)):
            try:
                sample = memory_snapshot(scope, root)
                data = sample["groups"][str(scope)]
            except (OSError, ValueError, KeyError):
                continue
            samples.append(sample)
            groups[label] = {key + "_mib": data[key] // MIB if data[key] is not None else None
                             for key in ("current", "high", "hard", "clean_cache")}
            groups[label]["pressure"] = data["pressure"]
        def constraining(sample):
            return min([sample["available"], *(row["hard"] - row["current"] for row in sample["groups"].values()
                                               if row["hard"] is not None)])

        return groups, min(samples, key=constraining) if samples else fallback

    def launchers(self, *, check_version=True):
        index = CODEX.parent / "sha256sums"
        verified = set()
        for line in private_read(index, AUTHORITY_UID, 1024).decode().splitlines():
            parts = line.split()
            if len(parts) != 2 or not re.fullmatch(r"[a-f0-9]{64}", parts[0]):
                raise AttemptError("Malformed pinned executable manifest", systemic=True)
            digest, name = parts
            if name not in ("codex", "codex-exec-server", "codex-code-mode-host") or name in verified:
                raise AttemptError("Unexpected pinned executable name", systemic=True)
            binary = CODEX.parent / name
            info = binary.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != AUTHORITY_UID
                    or info.st_mode & 0o022 or not info.st_mode & stat.S_IXOTH):
                raise AttemptError(f"Pinned {name} has unsafe ownership or mode", systemic=True)
            with binary.open("rb") as stream:
                actual = hashlib.file_digest(stream, "sha256").hexdigest()
            if actual != digest:
                raise AttemptError(f"Pinned {name} integrity check failed", systemic=True)
            verified.add(name)
        if verified != {"codex", "codex-exec-server", "codex-code-mode-host"}:
            raise AttemptError("Incomplete pinned executable manifest", systemic=True)
        if check_version and self.worker.run([CODEX, "--version"], "/")[1].splitlines()[-1:] != [b"codex-cli 0.175.0"]:
            raise AttemptError("Pinned Codex version mismatch", systemic=True)
        checks = self.config.get("checks_policy_digest")
        if checks and sha(SETTINGS.with_name("requirements.toml").read_bytes()) != checks:
            raise AttemptError("Worker Codex policy differs from the installed HS5 policy", systemic=True)
        if sha(POLICY.read_bytes()) != (checks if self.scope else self.config["policy_digest"]):
            raise AttemptError("Managed Codex policy differs from the installed HS5 policy", systemic=True)

    def git(self, cwd, *args):
        return git_text(self.worker, cwd, *args, timeout=120)

    def baseline(self):
        self.github.verify()
        self.verify_git_config()
        tip, _ = self.github.get(f"/commits/{self.base_branch}")
        base = tip.get("sha", "")
        tree = (tip.get("commit") or {}).get("tree", {}).get("sha", "")
        if not OID.fullmatch(base) or not OID.fullmatch(tree):
            raise AttemptError("Invalid default branch identity", systemic=True)
        def have_tree():
            status, out = git(self.worker, self.canonical, "rev-parse", "--verify", f"{base}^{{tree}}", check=False)
            return (status == 0 and out.decode().strip() == tree
                    and git(self.worker, self.canonical, "cat-file", "-t", tree, check=False)[1].strip() == b"tree")

        if self.bounded_operation("verify default branch", have_tree):
            return base, tree
        with self.workload("fetch default branch", "git"):
            with os.fdopen(os.open(STATE / ".fetch-lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
                                    0o600), "rb") as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as error:
                    raise ResourceWait("fetch default branch", "git", "reserved",
                                       "The peer worker is fetching the default branch") from error
                if not have_tree():
                    self.git(self.canonical, "fetch", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head",
                             f"https://github.com/{self.repo}.git", f"+refs/heads/{self.base_branch}:{REF}")
                current, _ = self.github.get(f"/commits/{self.base_branch}")
                if current.get("sha") == base and have_tree():
                    return base, tree
        raise AttemptError("The default branch moved during fetch. Recheck on the next poll.", "awaiting")

    def applicable_base(self, approved, master, previous=None, *, record=None):
        return self.bounded_operation("verify base ancestry",
                                      lambda: self._applicable_base(approved, master, previous, record=record))

    def _applicable_base(self, approved, master, previous=None, *, record=None):
        """Check ancestry. Git and independent review assess integration on the actual candidate."""
        base = record["base"] if record else approved["base"]
        for commit in {approved["base"], base, previous} - {None, master}:
            if git(self.worker, self.canonical, "merge-base", "--is-ancestor", commit, master, check=False)[0]:
                raise AttemptError("Retained base is no longer reachable from the default branch")
        return base, self.git(self.canonical, "rev-parse", f"{base}^{{tree}}")

    def scope_changed(self, base, master, paths):
        if base == master:
            return False
        def compare():
            changed = git(self.worker, self.canonical, "diff", "--no-renames", "--name-only", "-z",
                          base, master, "--")[1].split(b"\0")
            return overlaps(map(os.fsdecode, changed), paths)

        return self.bounded_operation("check approved scope against default branch", compare)

    def verify_git_config(self):
        return self.bounded_operation("verify canonical Git configuration", self._verify_git_config)

    def _verify_git_config(self):
        config = self.canonical / ".git/config"
        if self.canonical.resolve() != self.canonical or config.resolve() != config:
            raise AttemptError("HS5 source repository path was replaced", systemic=True)
        data = git(self.worker, self.canonical, "config", "--file", str(config), "--no-includes",
                   "--null", "--list")[1]
        permitted = {b"core.repositoryformatversion\n0", b"core.filemode\ntrue",
                     b"core.bare\nfalse", b"core.logallrefupdates\ntrue"}
        if set(data.split(b"\0")) - {b""} != permitted:
            raise AttemptError("HS5 source repository configuration differs from clean Git init",
                               systemic=True)

    def verify_workspace(self, record):
        return self.bounded_operation("verify implementation workspace", lambda: self._verify_workspace(record))

    def _verify_workspace(self, record):
        workspace = Path(record["workspace"])
        self.verify_git_config()
        if (workspace.parent != self.workspace or self.workspace.is_symlink() or workspace.is_symlink()
                or workspace.resolve() != workspace or not workspace.is_dir()
                or workspace.stat().st_dev != MOUNT.stat().st_dev
                or self.git(workspace, "rev-parse", "--path-format=absolute", "--git-common-dir")
                != str(self.canonical / ".git")
                or self.git(workspace, "symbolic-ref", "--short", "HEAD") != record["branch"]
                or self.git(workspace, "rev-parse", "HEAD") != record["base"]):
            raise AttemptError("Candidate workspace, branch or Git base changed", systemic=True)

    def linked_pull(self, number, event):
        """A merged PR on another issue's branch may only mention this issue in passing."""
        source = (event.get("source") or {}).get("issue") or {}
        link = source.get("pull_request") or {}
        match = re.fullmatch(rf"https://api.github.com/repos/{re.escape(self.repo)}/pulls/(\d+)", link.get("url", ""))
        if not match:
            return None
        pull = int(match[1])
        if event.get("event") != "cross-referenced" or not link.get("merged_at"):
            return pull
        target = rf"(?:#|https://github\.com/{re.escape(self.repo)}/issues/){number}\b"
        claim = r"\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?|implements?|issue)\b[^\n]*"

        def permits_exclusion(item):
            title, body = item.get("title"), item.get("body")
            return (all(isinstance(text, str) and text.strip() for text in (title, body))
                    and not re.search(target, title) and not re.search(claim + target, body, re.I))

        if not permits_exclusion(source):
            return pull
        # Timeline entries omit the head ref. Keep ambiguous ownership blocking.
        pr, _ = self.github.get(f"/pulls/{pull}")
        branch = (pr.get("head") or {}).get("ref") or ""
        if (pr.get("number") == pull and pr.get("merged") is True and permits_exclusion(pr)
                and re.match(r"(?:feat|fix|chore)/[1-9]\d*-", branch)
                and not re.search(rf"(?:^|/){number}(?:-|$)", branch)):
            return None
        return pull

    def conflicts(self, number, exclude=None, allowed_pr=None, own_commits=(), *, master=None):
        def local_refs():
            refs = self.git(self.canonical, "for-each-ref", "--format=%(refname)", "refs/heads")
            operator = self.home / self.repo.split("/")[1]
            if operator.is_dir():
                refs += "\n" + self.git(operator, "for-each-ref", "--format=%(refname)", "refs/heads")
            return refs

        refs = self.bounded_operation("inspect existing implementation branches", local_refs)
        for ref in refs.splitlines():
            branch = ref.removeprefix("refs/heads/")
            if branch != exclude and re.search(rf"(?:^|/){number}(?:-|$)", branch):
                raise AttemptError(f"Existing local branch {branch}")
        for event in self.github.pages(f"/issues/{number}/timeline"):
            linked = self.linked_pull(number, event)
            if linked is not None and linked != allowed_pr:
                raise AttemptError(f"Existing linked pull request #{linked}")
            commit = event.get("commit_id") or ""
            if commit and commit in own_commits:
                continue
            if event.get("event") in ("closed", "referenced") and OID.fullmatch(commit):
                if master is None:
                    master = self.remote_tip()
                def status():
                    return git(self.worker, self.canonical, "merge-base", "--is-ancestor", commit, master,
                               check=False)[0]

                result = self.bounded_operation("verify implementation reference", status)
                if not result or result != 1 and self.acceptance_ancestry(commit, master):
                    raise AttemptError(f"Existing implementation reference {commit}")
        for pr in self.github.pages("/pulls?state=open"):
            if pr.get("number") != allowed_pr and (
                re.search(rf"(?:^|/){number}(?:-|$)", pr["head"]["ref"])
                or re.search(rf"(?<!\w)#{number}\b", (pr.get("body") or "") + " " + pr["title"])
            ):
                raise AttemptError(f"Existing open pull request #{pr['number']}")

    def authorized_issue(self, approved):
        number = approved["issue"]
        issue = self.github.issue(number)
        if (issue.get("state") != "open" or LABEL not in {label["name"] for label in issue["labels"]}
                or revision(issue) != approved["revision"]):
            raise AttemptError("GitHub label withdrawn, issue closed or requirements changed", "awaiting")
        with self.ledger.transaction() as state:
            if state["approvals"].get(str(number)) != approved:
                raise AttemptError("Operator approval was withdrawn or changed", "awaiting")
        return issue

    def prerequisite(self, number, base, *, native=False, tick=lambda: None):
        tick()
        try:
            issue = self.github.issue(number, allow_pull=True)
        except AttemptError as error:
            if str(error).endswith("HTTP 404"):
                return dict(issue=number, result="issue-not-found", state="unverified", native=native)
            raise
        if "pull_request" in issue:
            return dict(issue=number, result="not-an-issue", state="unverified", native=native)
        entry = dict(issue=number, title=issue["title"], state=issue["state"], native=native)
        if issue["state"] == "open":
            return dict(entry, result="open")
        if issue["state"] != "closed" or issue.get("state_reason") != "completed":
            return dict(entry, result="not-completed")
        pulls, integrations = {}, []
        closing = (rf"(?im)(?:^|[.!?]\s+|\n)[ \t]*(?:[-*] +)?"
                   rf"(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)[ :]+"
                   rf"(?:#|{re.escape(self.repo)}#|https://github\.com/{re.escape(self.repo)}/issues/){number}\b")
        for i, event in enumerate(islice(self.github.pages(f"/issues/{number}/timeline"), 101)):
            tick()
            if i == 100:
                return dict(entry, result="unverifiable")
            pull = self.linked_pull(number, event)
            if not pull:
                continue
            pulls[pull] = pulls.get(pull, False) or event.get("event") in ("connected", "closed")
            if len(pulls) > 12:
                return dict(entry, result="unverifiable")
        for pull, connected in pulls.items():
            tick()
            pr, _ = self.github.get(f"/pulls/{pull}")
            merged = self.merged_pr(pull, pr=pr)
            body = re.sub(r"(?ms)^ {0,3}(?:```|~~~).*?(?:^ {0,3}(?:```|~~~)[^\n]*$|\Z)", "", pr.get("body") or "")
            body = re.sub(r"(?s)<!--.*?(?:-->|\Z)", "", body)
            body = re.sub(r"(?m)^(?: {4}|\t)[^\n]*", "", body)
            linked = connected or re.search(closing, body)
            if merged and linked:
                status = self.bounded_operation("verify prerequisite ancestry", lambda: git(
                    self.worker, self.canonical, "merge-base", "--is-ancestor", merged[0], base,
                    check=False, tick=tick)[0])
                integrations.append((pull, merged[0], status))
        if len(integrations) > 1:
            return dict(entry, result="ambiguous-integration")
        if not integrations:
            return dict(entry, result="no-linked-merge")
        pull, commit, status = integrations[0]
        if status:
            return dict(entry, result="outside-base" if status == 1 else "unverifiable",
                        linked_pr=pull, integration_commit=commit)
        return dict(entry, result="integrated", pr=pull, integration_commit=commit)

    def plan_dependencies(self, number, base, proposed=(), *, tick=lambda: None):
        """Resolve native and agent-identified prerequisites from GitHub, never agent-supplied PRs."""
        native = set()
        for i, item in enumerate(islice(self.github.pages(f"/issues/{number}/dependencies/blocked_by"), 25)):
            tick()
            if i == 24:
                raise AttemptError("Native prerequisite list exceeds the supported bound")
            if self.dependency_repo(item):
                native.add(item["number"])
        if number in native or len(native | set(proposed)) > 24:
            raise AttemptError("Prerequisite list is self-referential or exceeds the supported bound")
        decisions = [self.prerequisite(dep, base, native=dep in native, tick=tick) for dep in sorted(native | set(proposed))]
        # Preserve equivalent historical decision identities for an open or integrated issue.
        for item in decisions:
            if item["result"] in ("open", "integrated"):
                item.pop("result")
        return decisions

    def discover_prerequisite(self, issue, base, selector, tick):
        number = selector.get("issue")
        if number is None:
            reference = selector["reference"]
            token = rf"(?<![\w.-]){re.escape(reference)}(?![\w.-])"
            if selector.get("path"):
                status, content = self.bounded_operation("read pinned prerequisite reference", lambda: git(
                    self.worker, self.canonical, "show", f'{base}:{selector["path"]}',
                    check=False, timeout=5, limit=65536, tick=tick))
                if status or not re.search(token, content.decode("utf-8", "replace"), re.I):
                    return {"result": "unverifiable-reference"}
            milestone = selector.get("milestone") or (issue.get("milestone") or {}).get("number")
            if not milestone:
                return {"result": "missing-milestone"}
            tick()
            items, links = self.github.get(f"/issues?milestone={milestone}&state=all&per_page=100&page=1")
            if not isinstance(items, list) or 'rel="next"' in links:
                return {"result": "unverifiable-reference"}
            matches = [item["number"] for item in items if "pull_request" not in item
                       and self.dependency_repo(item) and re.match(rf"{token}(?:\s|:|$)", item["title"], re.I)]
            if len(matches) != 1:
                return {"result": "ambiguous-reference" if matches else "reference-not-found"}
            number = matches[0]
        if number == issue["number"]:
            return {"result": "self-reference"}
        try:
            return self.prerequisite(number, base, tick=tick)
        except AttemptError as error:
            if str(error).endswith("HTTP 404"):
                return {"result": "issue-not-found"}
            raise

    def authorized(self, approved, base, candidate=None, *, master=None):
        number = approved["issue"]
        issue = self.authorized_issue(approved)
        if approved.get("scope_from_plan"):
            proposed = workflow.scope(candidate)["prerequisites"] if candidate else []
            decisions = self.plan_dependencies(number, base, proposed)
            if candidate and (any("pr" not in d for d in decisions)
                              or decisions != candidate["dependencies"]):
                raise AttemptError("Approved prerequisites changed or lack an accepted merge")
        else:
            decisions = self.fixed_dependencies(approved, base)
        published = (candidate or {}).get("publication", {})
        self.conflicts(number, exclude=candidate["branch"] if candidate else None,
                       allowed_pr=published.get("pr"), own_commits=published.get("commits", []), master=master)
        return issue, decisions

    def fixed_dependencies(self, approved, base):
        number = approved["issue"]
        decisions = []
        dependencies = {str(item["number"]) for item in self.github.pages(f"/issues/{number}/dependencies/blocked_by")
                        if self.dependency_repo(item)}
        if not dependencies <= approved["prerequisites"].keys():
            raise AttemptError("Native prerequisite lacks an approved merge PR mapping")
        for dep, pull in sorted(approved["prerequisites"].items()):
            issue_dep = self.github.issue(int(dep))
            merged, _ = self.github.get(f"/pulls/{pull}")
            commit = merged.get("merge_commit_sha") or ""
            linked = any(self.linked_pull(dep, event) == pull for event in self.github.pages(f"/issues/{dep}/timeline"))
            if (issue_dep.get("state") != "closed" or issue_dep.get("state_reason") != "completed"
                    or not merged.get("merged") or merged["base"]["ref"] != self.base_branch
                    or not linked or not OID.fullmatch(commit) or self.bounded_operation(
                        "verify fixed prerequisite ancestry", lambda: git(
                        self.worker, self.canonical, "merge-base", "--is-ancestor", commit, base,
                        check=False)[0])):
                raise AttemptError(f"Prerequisite #{dep} lacks accepted integration in selected master")
            decisions.append({"issue": int(dep), "pr": pull, "integration_commit": commit})
        return decisions

    def dependency_repo(self, item):
        if item.get("repository_url") != f"https://api.github.com/repos/{self.repo}":
            raise AttemptError("Cross-repository dependency needs operator resolution")
        return True

    def evidence_dir(self, record, create=False):
        self.storage()
        path = STATE / f"attempt-{record['id']}"
        if create:
            path.mkdir(mode=0o700)
            sync_directory(STATE)
        safe_directory(path, 0)
        return path

    def bounded_evidence_read(self, path, owner):
        if self.worker.bounded and path.lstat().st_size > BOUNDED_LIST:
            raise BoundedLimit("Protected evidence exceeds the bounded read envelope")
        return private_read(path, owner, BOUNDED_LIST if self.worker.bounded else EVIDENCE_LIMIT)

    def snapshot(self, record, export=False, timeout=180, tick=lambda: None):
        def capture():
            return self._snapshot(record, export, timeout, tick)

        if not export:
            return self.bounded_operation("verify candidate source", capture)
        with self.workload("export candidate source", "git"):
            return capture()

    def _snapshot(self, record, export, timeout, tick):
        self.verify_workspace(record)
        argv = [PYTHON, "-I", str(Path(__file__).resolve()), "snapshot",
                record["base"], json.dumps(record["approved"].get("ignored_inputs", [])), str(int(export)),
                str(int(self.worker.bounded))]
        status, output = self.worker.run(argv, record["workspace"], timeout=timeout, check=False,
                                         limit=EVIDENCE_LIMIT, tick=tick, merge_stderr=False)
        if status == 75 and self.worker.bounded:
            raise BoundedLimit("Source exceeds bounded snapshot envelope")
        if status:
            raise AttemptError(f"Candidate source snapshot subprocess failed with status {status}")
        try:
            result = json.loads(output)
            if not isinstance(result, dict) or not all(
                    isinstance(result.get(key), str) and OID.fullmatch(result[key])
                    for key in ("source_tree", "index_tree")):
                raise ValueError("Missing source identities")
            if export and not all(isinstance(result.get(key), str) for key in (
                    "candidate_patch", "staged_patch", "unstaged_patch", "numstat")):
                raise ValueError("Missing source evidence")
        except (ValueError, TypeError) as error:
            raise AttemptError("Cannot export candidate source. Inspect workspace and file types.") from error
        return result

    @contextmanager
    def qualification_workspace(self, record, candidate, remaining, *, planning=False, review=False, pinned=False):
        self.storage()
        root = QUALIFICATION
        info = root.lstat()
        if (root.resolve() != root or not stat.S_ISDIR(info.st_mode) or info.st_uid != AUTHORITY_UID
                or info.st_mode & 0o022 or info.st_dev != MOUNT.stat().st_dev):
            raise AttemptError("Unsafe qualification workspace parent", systemic=True)
        # The same path is privately bound to a different directory in each unit.
        work = root / "work"
        work_info = work.lstat()
        if (work.resolve() != work or not stat.S_ISDIR(work_info.st_mode) or work_info.st_uid != AUTHORITY_UID
                or work_info.st_mode & 0o022 or work_info.st_dev != info.st_dev):
            raise AttemptError("Unsafe worker qualification directory", systemic=True)
        source_root, output, runtime = (work / name for name in ("source", "output", RUNTIME_TMP.name))
        source = source_root
        for parent in source.parents:
            if any(os.path.lexists(parent / ".cargo" / name) for name in ("config", "config.toml")):
                raise AttemptError("Ancestor Cargo configuration would affect qualification", systemic=True)

        def clear():
            if self.members():
                raise AttemptError("Qualification processes remain in the service cgroup", "interrupted", True)
            for path in (source_root, output, runtime):
                if os.path.lexists(path):
                    if path.is_symlink() or not path.is_dir():
                        raise AttemptError("Unexpected qualification scratch path", systemic=True)
                    shutil.rmtree(path)

        clear()
        try:
            source.mkdir(mode=0o755)
            if review:
                source.chmod(0o755)
                source = source / "candidate"
                source.mkdir()
            original = self.canonical if planning or pinned else record["workspace"]
            entries = materialize_tree(self.worker, original, candidate["source_tree"],
                                       source, remaining)
            verify_materialized(source, entries)
            if review:
                folder = source.parent / "evidence"
                folder.mkdir()
                folder.chmod(0o755)
                for name, data in self.review_files(candidate, record):
                    path = folder / name
                    path.write_bytes(data)
                    path.chmod(0o444)
                exports = [(source, entries)]
                progress = record["progress"]
                combined_tree = None
                if progress["stage"] == "premerge":
                    report = self.hosted_record(record)
                    if "master_changes" in report["evidence"]:
                        combined_tree = report["integration_tree"]
                elif progress["stage"] == "plan" and progress.get("integrate"):
                    combined_tree = progress["integrate"]
                if combined_tree:
                    combined = source.parent / "integration"
                    combined.mkdir()
                    combined.chmod(0o755)
                    exports.append((combined, materialize_tree(self.worker, original, combined_tree, combined, remaining)))

                def verify_review():
                    for directory, expected in exports:
                        verify_materialized(directory, expected)
                yield source.parent, self.worker, verify_review, None
                return
            if planning:
                # Intake needs the pinned source only. No writable build output or vendor seed.
                yield source, self.worker, lambda: verify_materialized(source, entries), None
                return
            output.mkdir(mode=0o700)
            cargo_home = output / "cargo"
            directories = [output / "home", output / "tmp", cargo_home]
            worker_policy = SETTINGS.with_name("requirements.toml")
            short_tmp = (self.scope and self.config.get("checks_policy_digest")
                         and worker_policy.read_bytes().endswith(RUNTIME_TMP_RULE))
            if short_tmp:
                # The short name is a unit-local bind of the same protected scratch tree.
                worker_root = root / self.scope.name.removesuffix(".service")
                if (not work.samefile(worker_root) or not RUNTIME_TMP.parent.samefile(work) or
                        any(os.path.lexists(p / ".git") for p in (work, *work.parents))):
                    raise AttemptError("Unsafe qualification runtime scratch bind", systemic=True)
                directories.append(runtime)
            for directory in directories:
                directory.mkdir(mode=0o700)
            environment = {
                "HOME": str(output / "home"), "XDG_CONFIG_HOME": str(output / "home/.config"),
                "CARGO_HOME": str(cargo_home), "CARGO_TARGET_DIR": str(output / "target"),
                "TMPDIR": str(output / "tmp"), "PATH": f"{RUST}:/usr/bin:/bin", "LC_ALL": "C.UTF-8",
                "CODEX_HOME": str(self.home / ".codex"), "CARGO_BUILD_JOBS": "1", "CLIPPY_JOBS": "1",
                "RUST_TEST_THREADS": "1", "CARGO_NET_OFFLINE": "true", "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
            }
            if short_tmp:
                # Cargo's target runner changes the test process environment only.
                environment["CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER"] = (
                    f"/usr/bin/env TMPDIR={RUNTIME_TMP}")
            dependency_lock = None
            config = b""
            if (source / "Cargo.lock").exists():
                dependency_lock = sha((source / "Cargo.lock").read_bytes())
                try:
                    prepared = private_read(root / "vendor-lock.sha256", AUTHORITY_UID, 128).decode().strip()
                except FileNotFoundError as error:
                    raise AttemptError("Trusted Cargo vendor store has not been prepared", "awaiting") from error
                vendor = root / "vendor"
                if (dependency_lock != prepared or vendor.resolve() != vendor or not vendor.is_dir()
                        or vendor.stat().st_uid != AUTHORITY_UID or vendor.stat().st_mode & 0o022):
                    raise AttemptError("No matching trusted Cargo vendor store for candidate lockfile",
                                       "awaiting")
                toolchain = source / "rust-toolchain.toml"
                if ((source / "rust-toolchain").exists() or (toolchain.exists() and tomllib.loads(
                        toolchain.read_text()).get("toolchain", {}).get("channel") != "1.92.0")):
                    raise AttemptError("Candidate Rust toolchain needs separate qualification", "awaiting")
                for tool in ("cargo", "rustc", "rustdoc"):
                    binary = RUST / tool
                    try:
                        info = binary.lstat()
                    except FileNotFoundError as error:
                        raise AttemptError("Protected Rust 1.92.0 toolchain has not been installed",
                                           "awaiting") from error
                    if (not stat.S_ISREG(info.st_mode) or info.st_uid != AUTHORITY_UID
                            or info.st_mode & 0o022 or binary.resolve() != binary):
                        raise AttemptError("Unsafe qualification Rust toolchain", systemic=True)
                # The sandbox can hide /proc/self/exe, which the loader uses for $ORIGIN.
                # The bundled LLD wrapper also requires it, so use the system linker.
                environment.update(RUSTC=str(RUST / "rustc"), RUSTDOC=str(RUST / "rustdoc"),
                                   LD_LIBRARY_PATH=str(RUST.parent / "lib"),
                                   RUSTFLAGS="-Clinker-features=-lld")
                config = ('[source.crates-io]\nreplace-with = "hs5-vendor"\n'
                          f'[source.hs5-vendor]\ndirectory = {json.dumps(str(vendor))}\n').encode()
            config_path = cargo_home / "config.toml"
            config_path.write_bytes(config)
            config_path.chmod(0o444)
            if self.account.pw_uid is not None:
                # The config is prepared while the parents are still coordinator-owned.
                for directory in (output, *directories):
                    os.chown(directory, self.account.pw_uid, self.account.pw_gid)
            qualifier = Runner(environment, self.account.pw_uid, self.account.pw_gid, self.members)
            def verify_inputs():
                if (cargo_home.is_symlink() or os.path.lexists(cargo_home / "config")
                        or config_path.is_symlink() or not config_path.is_file()):
                    raise AttemptError("Qualification Cargo configuration changed", "blocked", True)
                config_stat = config_path.lstat()
                if (config_stat.st_uid != AUTHORITY_UID or config_stat.st_nlink != 1
                        or config_stat.st_size != len(config) or config_path.read_bytes() != config):
                    raise AttemptError("Qualification Cargo configuration changed", "blocked", True)
                verify_materialized(source, entries)

            yield source, qualifier, verify_inputs, dependency_lock
        finally:
            clear()

    def settings_args(self, workspace):
        projects = ", ".join(f'{json.dumps(str(path))} = {{ trust_level = "untrusted" }}'
                             for path in (workspace, self.canonical))
        return ["-c", f"projects={{{projects}}}"]

    def app(self, workspace, deadline, tick, intervene, *, role=None, development=False):
        if (self.scope or getattr(self, "_diagnostic_scope", None)) and getattr(self, "_workload", None) != "agent":
            raise AttemptError("Codex launch requires an active agent admission", systemic=True)
        # V2 takes precedence over agents.enabled. Never delegate a writable turn.
        if development and role != "implementation":
            raise AttemptError("Only the implementation writer may use development permissions")
        delegate = bool(role and not development)
        argv = [CODEX, "app-server", "--listen", "stdio://", *codex_specialist_args(delegate),
                *CODEX_STANDARD_SPEED_ARGS,
                *self.settings_args(workspace)]
        if role:
            profile = "holy-development" if development else "holy-qualification"
            argv += ["--disable", "apps", "--disable", "memories", "-c",
                     f"default_permissions={profile}",
                     "-c", 'web_search="live"', "-c", "tools.web_search.allowed_domains=" + json.dumps(REFERENCE_DOMAINS)]
        return AppServer(self.worker, argv, workspace, deadline, tick, intervene)

    def workflow_config(self, directory=None):
        directory = directory or WORKFLOW
        try:
            return workflow.load(directory, self.config)
        except (KeyError, TypeError, ValueError, OSError) as error:
            raise AttemptError("Cannot load the installed WorkflowV2 definitions", "awaiting", True) from error

    def workers_stopped(self):
        _, output = self.platform.run([SYSTEMCTL, "show", UNIT, PEER, "--property=Id,LoadState,ActiveState"],
                                      "/", timeout=10)
        lines = [line for line in output.splitlines() if line]
        if len(lines) != 6:
            return False
        stopped = set()
        for offset in (0, 3):
            fields = dict(line.partition(b"=")[::2] for line in lines[offset:offset+3])
            if (fields.keys() != {b"Id", b"LoadState", b"ActiveState"} or fields[b"LoadState"] != b"loaded"
                    or fields[b"ActiveState"] not in (b"inactive", b"failed")):
                return False
            stopped.add(fields[b"Id"])
        return stopped == {UNIT.encode(), PEER.encode()}

    def activate(self, request):
        source = request["source"]
        if not re.fullmatch(r"[a-f0-9]{64}", source):
            raise AttemptError("Supply the reviewed source digest")
        directory = REVISIONS / source
        proposed = self.workflow_config(directory)
        if directory.is_symlink() or proposed["source"] != source:
            raise AttemptError("Staged definitions or installed runtime differ from the approved digest")
        plan_review = request.get("plan_review")
        if plan_review is not None:
            publication.require(set(request) == {"source", "rollback", "previous_programs", "plan_review"}
                                and request["rollback"] is False and isinstance(plan_review, dict)
                                and set(plan_review) == {"attempt", "review", "record_sha256"}
                                and re.fullmatch(r"[1-9]\d*-[1-9]\d*-[a-f0-9]{8}", plan_review["attempt"])
                                and all(re.fullmatch(r"[a-f0-9]{64}", plan_review[k])
                                        for k in ("review", "record_sha256")), "Invalid plan review continuation")
            review_issue = self.github.issue(int(plan_review["attempt"].split("-")[0]))
            prior_review_config = workflow.load(directory, self.config, previous_programs=request["previous_programs"])
        with execution_lock(), self.ledger.transaction(write=True) as state:
            if not state["paused"] or state["manual"]:
                raise AttemptError("Pause and stop both workers before configuration activation")
            self.launchers()
            if plan_review:
                publication.require(not state["hold"] and self.workers_stopped() and not self.other_work()
                                    and source != prior_review_config["source"]
                                    and WORKFLOW.resolve().name in (prior_review_config["source"], source)
                                    and state["configurations"].get(prior_review_config["source"]) == prior_review_config["revision"],
                                    "Plan review continuation requires the stopped workers and the registered retained policy")
            continuing = set(request.get("premerge", []))
            question = request.get("question")
            recovery = request.get("qualification_recovery")
            if recovery is not None:
                publication.require(set(request) == {"source", "rollback", "previous_programs", "qualification_recovery"}
                                    and request["rollback"] is False and not state["hold"],
                                    "Qualification recovery cannot accompany another activation")
                publication.require(self.workers_stopped() and not self.other_work(),
                                    "Stop both workers and close manual engineering sessions before recovery")
                key = str(int(recovery["attempt"].split("-")[0]))
                record = state["attempts"][key][-1]
                after = ((recovery.get("failed_manifest"), recovery.get("infrastructure_review"))
                         if record["progress"].get("qualification_recovery") else None)
                publication.require(recovery == workflow.qualification_recovery(
                    record, recovery["review"], recovery["failed_index"], after=after), "Qualification recovery changed")
                old_digest = record["progress"]["candidate"]["environment"]["policy"]
                raw = SETTINGS.with_name("requirements.toml").read_bytes()
                digest = sha(raw)
                compatible = {digest} if after else {digest, sha(raw.removesuffix(RUNTIME_TMP_RULE))}
                publication.require(raw.endswith(RUNTIME_TMP_RULE) and old_digest in compatible
                                    and self.config["checks_policy_digest"] == digest,
                                    "Qualification recovery must retain the worker policy apart from the initial runtime bind")
                if after:
                    publication.require(any(request["previous_programs"][name] != proposed["programs"][name]
                                            for name in ("holy-hs5.py", "hs5_runtime.py")),
                                        "A failed recovery requires a newly reviewed qualification runtime correction")
                prior = workflow.load(directory, dict(self.config, checks_policy_digest=old_digest),
                                      previous_programs=request["previous_programs"])
                publication.require(WORKFLOW.resolve().name in (prior["source"], source)
                                    and source not in state["configurations"]
                                    and state["configurations"].get(prior["source"]) == prior["revision"]
                                    and recovery["configuration"] == prior["revision"],
                                    "Qualification recovery must retain registered definitions and settings")
            checkpoints = {}
            for kind, size in (("turns", 3), ("baselines", 4)):
                for entry in request.get(kind, []):
                    publication.require(isinstance(entry, list) and len(entry) == size and OID.fullmatch(entry[2])
                                        and entry[0] not in checkpoints and
                                        (THREAD_ID.fullmatch(entry[1]) if size == 3 else re.fullmatch("[0-9a-f]{64}", entry[1])),
                                        "Specify distinct blocked attempts and exact turn or review and tree")
                    checkpoints[entry[0]] = entry
            if checkpoints:
                publication.require(set(request) <= {"source", "rollback", "turns", "baselines", "previous_programs", "question"}
                                    and not (question and request.get("baselines")),
                                    "Only a retained policy denial can accompany a question")
            migration = request.get("migration")
            if migration is not None:
                publication.require(question and set(request) == {
                    "source", "rollback", "question", "previous_programs", "migration"},
                    "Migrate only a single reviewed checkpoint")
            if question is not None:
                publication.require(not continuing and isinstance(question, list) and len(question) == 2,
                                    "Specify a single owner decision checkpoint")
                publication.require(question[0] not in checkpoints, "Specify distinct blocked attempts")
            replace = request.get("replace_stale_run")
            supplement = request.get("supplement_evidence")
            if supplement is not None:
                publication.require(replace is None and len(continuing) == 1 and re.fullmatch("[0-9a-f]{64}", supplement),
                                    "Evidence supplement requires one attempt and its hosted SHA-256")
            if replace is not None:
                publication.require(type(replace) is int and replace > 0 and len(continuing) == 1,
                                    "Replacement requires one named attempt and one run")
            if continuing or question or checkpoints:
                # The playbook has installed the new programs and time limits. Verify the
                # previous settings against the registered revision before using them.
                settings = self.config.copy()
                if migration is not None:
                    for name in ("implementation", "qualification"):
                        settings[name + "_seconds"] = migration["times"][name]["original"]
                if replace and request.get("legacy_source"):
                    files = workflow.legacy_ci_files((WORKFLOW / "config.toml").read_text(), proposed)
                    settings.pop("target")
                    prior = workflow.identity(files, request["previous_programs"], settings)
                    publication.require(prior["source"] == request["legacy_source"] == WORKFLOW.resolve().name,
                                        "Legacy CI source changed")
                else:
                    prior = workflow.load(WORKFLOW if migration is not None else directory, settings,
                                          previous_programs=request["previous_programs"])
                    if (question and not migration and not checkpoints and "checks_policy_digest" in settings
                            and state["configurations"].get(prior["source"]) != prior["revision"]):
                        # First worker-only profile installation. Keep every original setting pinned.
                        del settings["checks_policy_digest"]
                        prior = workflow.load(directory, settings, previous_programs=request["previous_programs"])
                publication.require(not request["rollback"]
                                    and state["configurations"].get(prior["source"]) == prior["revision"],
                                    "Recovery cannot change engineering definitions or settings")
            for key, grant in state["approvals"].items():
                latest = grant_attempt(state["attempts"].get(key), grant) or {}
                if latest.get("status") in ("accepted", "rejected", "superseded"):
                    continue
                if recovery and latest.get("id") == recovery["attempt"]:
                    self.bind_qualification_recovery(state, latest, recovery, proposed["revision"])
                    recovery = None
                if plan_review and latest.get("id") == plan_review["attempt"]:
                    publication.require(latest["approved"] == grant
                                        and workflow.binding(latest) == prior_review_config["revision"]
                                        and sha(json_bytes(latest)) == plan_review["record_sha256"],
                                        "Retained plan review or authorization changed after validation")
                    self.retained_plan(latest, plan_review["review"], review_issue)
                    p = latest["progress"]
                    if "continuation" in p:
                        p.setdefault("continuation_history", []).append(p["continuation"])
                    p["continuation"] = dict(previous=prior_review_config["revision"], revision=proposed["revision"],
                                             plan_review=plan_review["review"], checkpoint=plan_review["record_sha256"],
                                             at=time.time())
                    plan_review = None
                if latest.get("id") in checkpoints:
                    entry = checkpoints.pop(latest["id"])
                    if request.get("question"):
                        native = (latest.get("inference") or [{}])[-1]
                        publication.require(native.get("classification") == "policy" and not native["writable"],
                                            "Only a retained policy denial can accompany a question")
                    bind = self.bind_pending_turn if len(entry) == 3 else self.bind_baseline_review
                    bind(state, latest, entry, prior["revision"], proposed["revision"])
                if question and latest.get("id") == question[0]:
                    if migration is not None:
                        names = ("implementation", "qualification")
                        expected = workflow.migration(latest, prior, proposed,
                                                      {k: settings[k+"_seconds"] for k in names},
                                                      {k: self.config[k+"_seconds"] for k in names})
                        publication.require(json_bytes(expected) == json_bytes(migration),
                                            "Policy, allocations or checkpoint changed since confirmation")
                    info = self.owner_question(state, int(key), prior, migration=migration)
                    progress = latest["progress"]
                    previous = progress.get("continuation")
                    publication.require(info["binding"]["sha256"] == question[1]
                                        and workflow.binding(latest) == prior["revision"]
                                        and proposed["revision"] != prior["revision"]
                                        and (not previous or (("budgets" in info["binding"] or "amendment" in info["binding"])
                                                              and previous.get("question") != question[1]))
                                        and ("publication" not in latest or "hosted_sha256" in info["binding"]
                                             or "draft" in info["binding"])
                                        and grant["workflow"] == workflow.AUTONOMOUS,
                                        "Wrong owner decision checkpoint or configuration")
                    if previous:
                        progress.setdefault("continuation_history", []).append(previous)
                    progress["continuation"] = dict(previous=prior["revision"], revision=proposed["revision"],
                                                    question=question[1], at=time.time())
                    if migration is not None:
                        progress["continuation"]["migration"] = migration
                        for name, allocation in migration["times"].items():
                            latest[name + "_left"] = allocation["new_remaining"]
                        status, reason = workflow.correct(progress, proposed["corrections"]["implementation"])
                        publication.require(status == "running", reason)
                        progress["finished"] = False
                        latest.update(status="answered", reason=None)
                    question = None
                if latest.get("id") in continuing:
                    binding = workflow.binding(latest)
                    publication.require(grant == latest["approved"] and binding == prior["revision"],
                                        "Wrong premerge grant or attempt")
                    pub = latest.get("publication", {})
                    if supplement:
                        previous = self.premerge_checkpoint(latest)
                        publication.require(latest["status"] == "blocked" and not latest.get("resume_status")
                                            and latest["progress"]["hosted_sha256"] == supplement
                                            and latest["progress"]["hosted_passed"] and previous["conclusion"] == "success"
                                            and previous["base"] == pub["ci_base"] != previous["approved_base"]
                                            and previous["evidence"].get("files") and "master_changes" not in previous["evidence"]
                                            and "supplement" not in pub and "refresh" not in pub and "ready_sha256" not in pub
                                            and latest["implementation_left"] > 0 and latest["qualification_left"] > 0
                                            and self.retry_limit(latest) > 0, "Not eligible for supplemental premerge evidence")
                        pub["supplement"] = supplement
                        latest.update(status=publication.CI, reason=None)
                    elif replace:
                        publication.require(latest["status"] == "blocked" and latest.get("resume_status") == publication.CI
                                            and latest.get("reason") in ("Required check belongs to a different Actions suite, job or attempt",
                                                                         "Actions tested the previous integration",
                                                                         publication.COMMIT_CHANGED)
                                            and "replacement" not in pub and "refresh" not in pub
                                            and replace not in pub["stale_runs"], "Not eligible for stale run replacement")
                        p = latest["progress"]
                        if p["stage"] == "architecture":
                            workflow.verify_draft(latest, self.record_answers(latest))
                            publication.require(grant["workflow"] == workflow.AUTONOMOUS and grant.get("reopen_for_ci") is True
                                                and not latest.get("cancel") and not latest.get("draft_pending")
                                                and pub.get("refresh_for") == [pub["head"], pub["ci_base"]]
                                                and pub["tree"] == p["candidate"]["source_tree"]
                                                and not {"qualified_base", "integration", "ci_run", "ready_sha256", "target"} & pub.keys()
                                                and "hosted_sha256" not in p and latest["implementation_left"] > 0
                                                and min(self.config["retries"], proposed["execution"]["retries"]) > 0,
                                                "Not a reserved first CI refresh")
                        else:
                            publication.require(pub["qualified_base"] != pub["ci_base"] and pub["ci_run"] in pub["stale_runs"],
                                                "No stale prior qualification")
                            self.premerge_checkpoint(latest, refreshing=True)
                        pub.update(refresh="replace", replacement=replace)
                        latest.update(status=latest.pop("resume_status"), reason=None)
                    elif latest.get("reason") == "Missing integration evidence for this Actions run and attempt":
                        # Reinspect the completed replacement. Never reserve another reopen.
                        publication.require(latest["status"] == "blocked" and latest.get("resume_status") == publication.CI
                                            and "refresh" not in pub and pub["qualified_base"] != pub["ci_base"]
                                            and pub["ci_run"] in pub["stale_runs"] and pub.get("replacement") in pub["stale_runs"],
                                            "Not waiting for replacement CI evidence")
                        self.premerge_checkpoint(latest, refreshing=True)
                        latest.update(status=latest.pop("resume_status"), reason=None)
                    elif pub.get("refresh") == "draft":
                        # Continue the reserved operation, even if the old convergence wait timed out.
                        expired = (latest["status"] == "blocked" and latest.get("resume_status") == publication.CI
                                   and latest.get("reason") == "PR base did not converge with master")
                        waiting = latest["status"] == publication.CI and not latest.get("resume_status")
                        publication.require(waiting or expired, "Not waiting for the PR base")
                        self.premerge_checkpoint(latest, refreshing=True)
                        if expired:
                            latest.update(status=latest.pop("resume_status"), reason=None)
                    else:
                        publication.require(latest["status"] == "blocked" and not latest.get("resume_status")
                                            and "premerge_configuration" not in latest, "Wrong premerge checkpoint")
                        self.premerge_checkpoint(latest)
                    latest["premerge_configuration"] = proposed["revision"]
                    continuing.remove(latest["id"])
                if grant.get("workflow") and (workflow.binding(latest) if latest else grant["configuration"]) != proposed["revision"]:
                    raise AttemptError(f"Configuration pinned by #{key}. Finish or explicitly withdraw it first.")
            publication.require(not continuing and not question and not checkpoints and not recovery and not plan_review,
                                "Unknown continuation attempt")
            if any(h[-1]["status"] in ACTIVE or h[-1].get("draft_pending")
                   or ("publication" in h[-1] and h[-1]["status"] in (workflow.CHECKED, workflow.READY))
                   for h in state["attempts"].values()):
                raise AttemptError("Resolve outstanding execution and readiness before activating")
            known = state.setdefault("configurations", {})
            if request["rollback"] and known.get(source) != proposed["revision"]:
                raise AttemptError("Rollback requires a previously activated compatible revision")
            # Only definitions change. The ledger, grants and revocations stay in place.
            temporary = WORKFLOW.with_name(".activate-" + secrets.token_hex(4))
            temporary.symlink_to(directory)
            os.replace(temporary, WORKFLOW)
            sync_directory(WORKFLOW.parent)
            known[source] = proposed["revision"]
        return proposed["revision"]

    def retry_limit(self, record):
        limit = self.config["retries"]
        if record["approved"].get("workflow"):
            limit = min(limit, self.workflow_config()["execution"]["retries"])
        return limit

    def usage(self):
        if not self.scope:
            return {}
        usage = dict(line.split() for line in (self.scope / "cpu.stat").read_text().splitlines())
        return {"unit_cpu_usec": int(usage["usage_usec"]),
                "unit_memory_peak_bytes": int((self.scope / "memory.peak").read_text())}

    def active_error(self, record, error):
        self.ledger.update(record, status="stopping", reason=str(error), disposition=error.status,
                           systemic=error.systemic, retry_at=error.retry_at,
                           approval_request=error.request_context)

    def monitored(self, record):
        last_remote_check = time.monotonic()
        remote = None

        def verify_remote(result):
            try:
                api = self.github
                if isinstance(api, GitHub):
                    api = copy(api)
                    @contextmanager
                    def admit_monitoring(operation, category):
                        if category != "metadata":
                            raise ResourceWait(operation, category, "reserved",
                                               "Authorization monitor response exceeds its metadata envelope")
                        with self.workload(operation, category, background=True):
                            yield

                    api.admission = admit_monitoring
                issue = api.issue(record["issue"])
                if (issue.get("state") != "open" or LABEL not in {label["name"] for label in issue["labels"]}
                        or revision(issue) != record["approved"]["revision"]):
                    raise AttemptError("GitHub withdrew approval or changed requirements", "awaiting")
            except ResourceWait as error:
                # An in-flight native submission must be reconciled after a
                # monitoring interruption. A local handoff can simply wait.
                if self.members():
                    failure = AttemptError("Cannot verify current GitHub authorization under resource pressure",
                                           "awaiting", retry_at=int(time.time()) + self.config["poll_seconds"])
                    failure.classification = "transient"
                    result.put(failure)
                else:
                    result.put(error)
            except AttemptError as error:
                result.put(error)
            except (KeyError, ValueError, TypeError, OSError):
                result.put(AttemptError("Cannot verify current GitHub authorization", "awaiting", True,
                                        int(time.time()) + 600))
            else:
                result.put(None)

        def tick():
            nonlocal last_remote_check, remote
            if STOP:
                raise AttemptError("Dispatcher was stopped", "interrupted")
            with self.ledger.transaction(timeout=0.25) as state:
                current = state["attempts"][str(record["issue"])][-1]
                if current.get("cancel"):
                    raise AttemptError("Attempt cancelled by operator", "cancelled")
                if state["approvals"].get(str(record["issue"])) != record["approved"]:
                    raise AttemptError("Operator approval was withdrawn or changed", "awaiting")
            now = time.monotonic()
            if remote is not None:
                try:
                    error = remote.get_nowait()
                except Empty:
                    if now - last_remote_check >= 15:
                        raise AttemptError("GitHub authorization recheck stalled", "awaiting", True,
                                           int(time.time()) + 600) from None
                else:
                    remote = None
                    if error:
                        raise error
            elif now - last_remote_check >= self.config["poll_seconds"]:
                last_remote_check = now
                # Remote reads must never tie up the local cancellation and deadline loop.
                remote = SimpleQueue()
                Thread(target=verify_remote, args=(remote,), daemon=True).start()

        # Process I/O calls this frequently. Limit filesystem writes/reads and mount probes.
        last = 0

        def bounded_tick():
            nonlocal last
            now = time.monotonic()
            if now - last >= 1:
                last = now
                tick()
                if self.scope:
                    used = int((self.scope / "memory.current").read_text())
                    record["sampled_memory_peak"] = max(used, record.get("sampled_memory_peak", 0))

        return bounded_tick

    def qualification_sandbox(self, source):
        return [CODEX, "sandbox", "--include-managed-config", "-P", "holy-checks", "--enable", "network_proxy",
                *self.settings_args(source), "--"]

    @staticmethod
    def qualification_program(name):
        return RUST / "cargo" if name == "cargo" else Path("/usr/bin") / name

    def probe_qualification(self, record, families, remaining, tick):
        """Check readiness on the pinned base before opening either agent workspace."""
        with self.qualification_phase("qualification readiness", tick), self.qualification_workspace(
                record, {"source_tree": record["base_tree"]}, remaining,
                                          pinned=True) as (source, runner, verify, lock):
            sandbox = self.qualification_sandbox(source)
            # Use the same sandbox workspace root as qualification. Materialization
            # rejects project Cargo configuration and the workspace checks its ancestors.
            cwd = source
            runner.env.update(RUSTC_WRAPPER="", RUSTC_WORKSPACE_WRAPPER="")

            def probe(name, argv, version=None, *, limit=4096):
                status, output = runner.run([*sandbox, *argv], cwd, timeout=remaining(), tick=tick,
                                             limit=limit, check=False)
                verify()
                if status:
                    return {"check": name, "status": "failed"}
                if version:
                    found = re.search(version, output.decode("utf-8", "replace"), re.M)
                    if not found:
                        return {"check": name, "status": "unexpected-version"}
                    return {"check": name, "status": "observed", "version": found.group(1)}
                return {"check": name, "status": "observed"}

            results = []
            programs = {family.split()[0] for family in families}
            paths = [str(self.qualification_program(name)) for name in sorted(programs)]
            if "cargo" in programs or lock:
                paths.extend(str(RUST / tool) for tool in ("cargo", "rustc", "rustdoc"))
            if "cargo fmt" in families:
                paths.extend(str(RUST / tool) for tool in ("cargo-fmt", "rustfmt"))
            if "cargo clippy" in families:
                paths.extend(str(RUST / tool) for tool in ("cargo-clippy", "clippy-driver"))
            resolve = ("import os, shutil, sys\n"
                      "for path in sys.argv[1:]:\n"
                      "    actual = shutil.which(os.path.basename(path))\n"
                      "    assert actual and os.path.samefile(actual, path)\n")
            writes = ("import os, tempfile\n"
                      "for key in ('CARGO_TARGET_DIR', 'TMPDIR'):\n"
                      "    directory = os.environ[key]\n"
                      "    os.makedirs(directory, exist_ok=True)\n"
                      "    with tempfile.TemporaryFile(dir=directory) as output:\n"
                      "        output.write(b'holy qualification probe')\n")
            results.append(probe("command resolution", [PYTHON, "-I", "-c", resolve, *sorted(set(paths))]))
            results.append(probe("writable build outputs", [PYTHON, "-I", "-c", writes]))
            if "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER" in runner.env:
                results.append(probe("test temporary output", [PYTHON, "-I", "-c", RUNTIME_TMP_PROBE, str(RUNTIME_TMP)]))
            for name in sorted(programs - {"cargo"}):
                results.append(probe(name, [self.qualification_program(name), "--version"], r"\b(\d+\.\d+(?:\.\d+)?)\b"))
            if "cargo" in programs or lock:
                for tool in ("cargo", "rustc", "rustdoc"):
                    results.append(probe(tool, [RUST / tool, "--version"], rf"^{tool} (1\.92\.0)\b"))
                for family, component in (("fmt", "rustfmt"), ("clippy", "clippy")):
                    if f"cargo {family}" in families:
                        results.append(probe(component, [RUST / "cargo", family, "--version"],
                                             r"\b(\d+\.\d+\.\d+)\b"))
                if "cargo clippy" in families:
                    try:
                        self.check_clippy_environment(cwd=source, runner=runner, timeout=remaining(), tick=tick)
                    except AttemptError as error:
                        if error.systemic or error.status == "interrupted":
                            raise
                        results.append({"check": "Clippy driver startup", "status": "failed"})
                    else:
                        results.append({"check": "Clippy driver startup", "status": "observed"})
                if lock:
                    results.append(probe("locked offline Cargo dependency resolution",
                                         [RUST / "cargo", "metadata", "--format-version", "1", "--locked", "--offline", "--all-features",
                                          "--manifest-path", source / "Cargo.toml"], limit=EVIDENCE_LIMIT))
                else:
                    results.append({"check": "locked offline Cargo dependency resolution", "status": "unverified"})
            return dict(result="observed" if all(item["status"] == "observed" for item in results) else "unavailable",
                        families=families, checks=results, profile="holy-checks",
                        observed_at=time.time(), cargo_lock_sha256=lock)

    def qualify(self, record, candidate, exported, evidence, remaining, tick, deadline, prefix="",
                *, baseline=False, environment=None, requalify=False, recovery=None):
        approved = workflow.scope(record)
        p = record.get("progress", {})
        indices = workflow.baseline_indices(p) if baseline else range(len(approved["commands"]))
        results = []
        with self.qualification_phase("candidate qualification", tick), self.qualification_workspace(
                record, candidate, remaining) as (source, qualifier, verify_inputs, dependency_lock):
            sandbox = self.qualification_sandbox(source)
            short_tmp = "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER" in qualifier.env
            if self.scope and recovery is not None and not short_tmp:
                raise AttemptError("Qualification recovery requires the private runtime temporary directory")
            if short_tmp or recovery is not None:
                status, _ = qualifier.run([*sandbox, PYTHON, "-I", "-c", RUNTIME_TMP_PROBE, str(RUNTIME_TMP)],
                                          source, timeout=remaining(), tick=tick, check=False)
                if status:
                    raise AttemptError("Qualification runtime temporary directory failed sandbox verification")
            system = os.uname()
            identity = dict(platform=[system.sysname, system.release, system.machine],
                            policy=self.config.get("checks_policy_digest", self.config["policy_digest"]),
                            profile="holy-checks", sandbox="codex-cli 0.175.0",
                            environment=sha(json_bytes(qualifier.env)), cargo_lock_sha256=dependency_lock,
                            source_modes=["0644", "0755"])
            if short_tmp:
                identity["runtime_tmp"] = str(RUNTIME_TMP)
            if dependency_lock or (self.scope and recovery is not None):
                for tool in ("cargo", "rustc"):
                    _, version = qualifier.run([*sandbox, RUST / tool, "--version"], source,
                                               timeout=remaining(), tick=tick)
                    if not any(line.startswith(f"{tool} 1.92.0 ".encode()) for line in version.splitlines()):
                        raise AttemptError(f"Incorrect pinned qualification {tool} version", "awaiting")
                    identity[tool] = version.decode().strip()
            if environment is not None:
                environment.update(identity)
            if recovery is not None:
                if self.scope and any(cmd[:2] == ["cargo", "clippy"] for cmd in approved["commands"]):
                    self.check_clippy_environment(cwd=source, runner=qualifier, timeout=remaining(), tick=tick)
                status, _ = qualifier.run([*sandbox, PYTHON, "-I", "-c", RECOVERY_PROBE,
                                           RUST / "cargo", str(RUNTIME_TMP)], source,
                                          timeout=remaining(), tick=tick, check=False)
                if status:
                    raise AttemptError("Recovery preflight failed the Cargo runner, fixture copy or sandbox socket check")
                verify_inputs()
                self.launchers()
                publication.require(workflow.binding(record) == self.workflow_config()["revision"]
                                    and read_report(evidence, recovery["previous"]) == p["candidate"],
                                    "Qualification recovery configuration or manifest changed")
                self.check_source(record)
                publication.require(not any(os.path.lexists(evidence / f"qualification-{prefix}{i+1}.log")
                                            for i in indices), "Recovery qualification logs already exist")
                preflight = recovery["state"] == "preflight"
                if not preflight:
                    publication.require(recovery["state"] == "queued" and recovery["readiness"] == identity,
                                        "Qualification environment changed since recovery preflight")
                remaining()
                with self.ledger.transaction(write=True) as state:
                    current = self.workflow_record(state, record)
                    publication.require(not state["paused"] and not state["hold"] and not state["manual"]
                                        and current["status"] == "qualifying" and current["progress"] == p,
                                        "Qualification recovery checkpoint changed")
                    if not preflight:
                        # Commit consumption before the first approved command can start.
                        current["progress"]["qualification_recovery"]["state"] = "executing"
                        recovery["state"] = "executing"
                if preflight:
                    recovery["readiness"] = identity
                    return None
            reusable = {}
            if baseline and p.get("baseline"):
                old = read_report(evidence, p["baseline"])
                if (old["attempt"] == record["id"] and old["base"] == record["base"]
                        and old["environment"] == identity and old["tree"] == record["base_tree"]):
                    reusable = {q["index"]: q for q in old["qualification"]}
            for i in indices:
                command = approved["commands"][i]
                prior = reusable.get(i)
                if prior and prior["argv"] == command and prior["source_tree"] == record["base_tree"]:
                    if prior["inventory"] != test_inventory(prior, private_read(evidence / prior["log"], AUTHORITY_UID)):
                        raise AttemptError("Baseline inventory changed")
                    results.append(prior)
                    continue
                index = i + 1
                if not baseline:
                    self.ledger.update(record, command_index=index, qualification=results)
                log_name = f"baseline-{prefix}{index}.log" if baseline else f"qualification-{prefix}{index}.log"
                if (evidence / log_name).exists():
                    raise AttemptError(f"Inspect interrupted qualification before replacing {log_name}")
                program = self.qualification_program(command[0])
                argv = [*sandbox, program, *command[1:]]
                started = time.monotonic()
                status, output = qualifier.run(argv, source, timeout=max(0, deadline - started),
                                               check=False, tick=tick)
                self.storage()
                atomic(evidence / log_name, output)
                results.append({"argv": command, "status": status, "log": log_name,
                                "sha256": sha(output), "seconds": time.monotonic() - started,
                                "source_tree": candidate["source_tree"]})
                verify_inputs()
                if baseline:
                    results[-1].update(index=i, inventory=test_inventory(results[-1], output))
                    continue  # Keep real baseline failures. Candidate gates still require success.
                if requalify and command[:2] == ["cargo", "test"]:
                    # Keep each libtest suite's actual totals, including ignored and filtered cases.
                    summaries = re.findall(rb"^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; "
                                           rb"(\d+) ignored; \d+ measured; (\d+) filtered out", output, re.M)
                    results[-1]["suites"] = [dict(zip(("passed", "failed", "ignored", "filtered"), map(int, row)))
                                             for row in summaries]
                self.ledger.update(record, qualification=results)
                if status and not requalify:
                    if prefix:
                        break  # Send the failure and its log to the independent reviewer.
                    raise AttemptError(f"Qualification command {index} failed with status {status}", "failed")
        if baseline:
            return dict(attempt=record["id"], base=record["base"], tree=record["base_tree"],
                        environment=identity, qualification=results)
        if self.snapshot(record, timeout=remaining(), tick=tick) != candidate:
            raise AttemptError("Original candidate changed after reconstruction", "blocked", True)
        inventory = [entry.split("\t", 2) for entry in exported["numstat"].split("\0") if entry]
        return results, dependency_lock, inventory

    @staticmethod
    def candidate_source(record, exported):
        source = {key: exported[key] for key in ("source_tree", "index_tree")}
        if source["index_tree"] != record["base_tree"] or source["source_tree"] == record["base_tree"]:
            raise AttemptError("Expected an unstaged candidate against the approved base")
        allowed = workflow.scope(record).get("paths")
        if allowed and any(row.split("\t", 2)[2] not in allowed
                           for row in exported["numstat"].split("\0") if row):
            raise AttemptError("Candidate exceeds the independently approved plan paths" if
                               record["approved"].get("scope_from_plan") else
                               "Candidate exceeds the owner-approved paths. Review scope before continuing.")
        return source

    def qualify_changes(self, record, evidence, turn, tick, *, previous=None, recovery=None):
        deadline = time.monotonic() + record["qualification_left"]

        def remaining():
            tick()
            budget = deadline - time.monotonic()
            if budget <= 0:
                raise AttemptError("Qualification deadline expired", "interrupted")
            return min(180, budget)

        exported = self.snapshot(record, export=True, timeout=remaining(), tick=tick)
        source = self.candidate_source(record, exported)
        patch = exported["candidate_patch"].encode("utf-8", "surrogateescape")
        if previous is None:
            name = f"candidate-{turn}.patch"
            atomic(evidence / name, patch)
        else:
            name = previous["patch"]
            if (previous["attempt"] != record["id"] or any(previous[k] != v for k, v in source.items())
                    or previous["patch_sha256"] != sha(patch) or private_read(evidence / name, AUTHORITY_UID) != patch):
                raise AttemptError("Requalification requires the exact retained source, index and patch")
        environment = {}
        qualified = self.qualify(record, source, exported, evidence, remaining, tick, deadline,
                                 prefix=f"{turn}-", environment=environment,
                                 requalify=previous is not None, recovery=recovery)
        remaining()
        record["qualification_left"] = deadline - time.monotonic()
        if qualified is None:
            return None  # Preflight ran only its synthetic probes.
        results, lock, inventory = qualified
        return dict(source, attempt=record["id"], patch=name, patch_sha256=sha(patch),
                    changed_files=inventory, cargo_lock_sha256=lock, qualification=results, environment=environment,
                    passed=len(results) == len(workflow.scope(record)["commands"]) and
                    all(item["status"] == 0 for item in results))

    def qualify_base(self, record, evidence, tick):
        p = record["progress"]
        deadline = time.monotonic() + record["qualification_left"]

        def remaining():
            tick()
            if time.monotonic() >= deadline:
                raise AttemptError("Qualification deadline expired", "interrupted")
            return min(180, deadline - time.monotonic())

        if self.bounded_operation("verify qualification baseline", lambda: self.git(
                self.canonical, "rev-parse", record["base"] + "^{tree}")) != record["base_tree"]:
            raise AttemptError("Approved baseline tree changed")
        n = len(p["turns"])
        # An inventory error leaves the raw log but no trustworthy exit receipt.
        # Collect again on the same base without replacing that evidence.
        link = p.get("continuation", {})
        recheck = link.get("inventory_log") and link["baseline"][1] == p["turns"][-1]["sha256"]
        prefix = f"{n}-retry-" if recheck else f"{n}-"
        report = self.qualify(record, {"source_tree": record["base_tree"]}, None, evidence,
                              remaining, tick, deadline, prefix=prefix, baseline=True)
        if recheck:
            expected = workflow.expected_guards(link["baseline"][3])
            for q in report["qualification"]:
                count = expected.get(str(q["index"]))
                inventory = q["inventory"]
                if count and inventory["passed"] + inventory["failed"] != count:
                    raise AttemptError("Baseline execution count changed")
        if not p.get("baseline") or p["baseline"]["sha256"] != sha(json_bytes(report)):
            p["baseline"] = save_report(evidence, f"baseline-{n}.json", report)
        remaining()
        return deadline - time.monotonic()

    def compare_base(self, record, evidence):
        p = record["progress"]
        candidate, scope = p["candidate"], workflow.scope(record)
        base = read_report(evidence, p["baseline"])
        identity = base["environment"]
        request = workflow.supplement(p)
        checks = candidate["qualification"]
        indices = workflow.baseline_indices(p)
        if (base["attempt"] != record["id"] or base["base"] != record["base"]
                or base["tree"] != record["base_tree"] or candidate["index_tree"] != base["tree"]
                or [q["index"] for q in base["qualification"]] != indices
                or identity["cargo_lock_sha256"] != candidate["cargo_lock_sha256"]
                or candidate.get("environment", identity) != identity
                or ("environment" not in candidate and not (request and request["expected"]))
                or [q["argv"] for q in checks] != scope["commands"][:len(checks)]
                or any(q["source_tree"] != candidate["source_tree"] for q in checks)
                or candidate["passed"] != (len(checks) == len(scope["commands"]) and not any(q["status"] for q in checks))):
            raise AttemptError("Baseline and candidate qualification identities differ")
        report = dict(baseline=p["baseline"], candidate_sha256=sha(json_bytes(candidate)),
                      plan=p["turns"][p["approved_plan"]]["sha256"], request=request,
                      candidate_environment=candidate.get("environment", "Legacy pinned versions only"),
                      comparisons=[])
        for old in base["qualification"]:
            i = old["index"]
            if old["source_tree"] != base["tree"] or old["argv"] != scope["commands"][i]:
                raise AttemptError("Baseline selection changed")
            inventory = test_inventory(old, private_read(evidence / old["log"], AUTHORITY_UID))
            if inventory != old["inventory"]:
                raise AttemptError("Baseline inventory changed")
            if i >= len(checks):
                continue  # Candidate qualification stopped on an earlier mandatory failure.
            new = checks[i]
            row = dict(index=i, baseline_status=old["status"], candidate_status=new["status"])
            report["comparisons"].append(row)
            try:
                current = test_inventory(new, private_read(evidence / new["log"], AUTHORITY_UID))
            except AttemptError:
                if not new["status"]:
                    raise
                row["incomplete"] = True  # E.g. a compiler error. Never eligible for approval.
                continue
            before, after = inventory["tests"], current["tests"]
            if request and str(i) in request["expected"] and (
                    inventory["passed"] + inventory["failed"] != request["expected"][str(i)]
                    or inventory["ignored"] or not before.keys() <= after.keys()
                    or any(after[name] == "ignored" for name in before)):
                raise AttemptError("Baseline guard executions differ from the requested comparison")
            row.update(candidate_inventory=current, missing=sorted(before.keys() - after.keys()),
                       added=sorted(after.keys() - before.keys()),
                       changed={k: [before[k], after[k]] for k in before.keys() & after.keys() if before[k] != after[k]},
                       existing_failures=sorted(k for k in after if before.get(k) == after[k] == "FAILED"),
                       new_failures=sorted(k for k in after if after[k] == "FAILED" and before.get(k) != "FAILED"))
        p["comparison"] = save_report(evidence, f'comparison-{len(p["turns"])}.json', report)

    def review_files(self, candidate, record=None):
        folder = self.evidence_dir({"id": candidate["attempt"]})
        files = [(folder, candidate["patch"], candidate["patch_sha256"])]
        files.extend((folder, q["log"], q["sha256"]) for q in candidate["qualification"])
        if record and (recovery := record["progress"].get("qualification_recovery")):
            for run in (*record["progress"].get("qualification_recovery_history", ()), recovery):
                files.append((folder, run["review"]["file"], run["review"]["sha256"]))
                for ref in (run["previous"], run.get("manifest")):
                    if ref:
                        retained = read_report(folder, ref)
                        files.append((folder, ref["file"], ref["sha256"]))
                        files.append((folder, retained["patch"], retained["patch_sha256"]))
                        files.extend((folder, q["log"], q["sha256"]) for q in retained["qualification"])
        if record and record["progress"].get("comparison") and candidate == record["progress"].get("candidate"):
            p = record["progress"]
            comparison = read_report(folder, p["comparison"])
            base = read_report(folder, p["baseline"])
            if (comparison["candidate_sha256"] != sha(json_bytes(candidate)) or comparison["baseline"] != p["baseline"]
                    or base["tree"] != record["base_tree"] or base["base"] != record["base"]):
                raise AttemptError("Comparison no longer covers this candidate and base")
            files.extend((folder, ref["file"], ref["sha256"]) for ref in (p["baseline"], p["comparison"]))
            files.extend((folder, q["log"], q["sha256"]) for q in base["qualification"])
        if record and record["progress"].get("reconciliations"):
            change = record["progress"]["reconciliations"][-1]
            files.extend((self.evidence_dir({"id": change["attempt"]}), name, digest)
                         for name, digest in change["files"].items())
        if record and (record["progress"]["stage"] == "premerge" or
                       ("amendment" in record["progress"] and "hosted_file" in record["progress"])):
            directory = self.evidence_dir(record)
            hosted = self.hosted_record(record).get("evidence", {})
            files.extend((directory, name, digest) for name, digest in hosted.get("files", {}).items())
        for folder, name, digest in dict.fromkeys(files):
            data = private_read(folder / name, AUTHORITY_UID)
            if sha(data) != digest:
                raise AttemptError(f"Candidate evidence changed: {name}")
            yield name, data

    def answers(self, progress, *, inference=None):
        allowance = BOUNDED_LIST

        def read(path, owner):
            nonlocal allowance
            if not self.worker.bounded:
                return private_read(path, owner)
            if path.lstat().st_size > allowance:
                raise BoundedLimit("Retained answers and receipts exceed the bounded evidence envelope")
            data = private_read(path, owner, allowance)
            allowance -= len(data)
            return data

        answers = []
        for step in progress["turns"]:
            previous = self.evidence_dir({"id": step["attempt"]})
            saved = read(previous / step["file"], AUTHORITY_UID)
            if sha(saved) != step["sha256"]:
                raise AttemptError("WorkflowV2 evidence changed. Reconcile before resumption.")
            answer = json.loads(saved)
            if (bool(answer.get("evidence_requests")) != bool(step.get("evidence_request"))
                    or step.get("verdict") != answer.get("verdict")):
                raise AttemptError("Evidence request differs from the recorded turn")
            answers.append(answer)
        steps = {step["turn"]: (step, answer) for step, answer in zip(progress["turns"], answers)}
        receipts = {}
        for job in progress.get("evidence_jobs", []):
            binding = job["binding"]
            if job["origin"] != "proactive":
                step, answer = steps.get(binding["turn"], ({}, {}))
                if (any(step.get(key) != binding[key] for key in ("attempt", "stage", "role"))
                        or step.get("sha256") != binding["response"]
                        or (job["origin"] == "request" and
                            workflow.evidence_selectors(answer.get("evidence_requests")) != job["selectors"])):
                    raise AttemptError("Evidence reservation does not match the saved request")
            for ref in [*job.get("previous_receipts", []), *([job["receipt"]] if "receipt" in job else [])]:
                report = read_report(self.evidence_dir({"id": binding["attempt"]}), ref, read)
                if report["binding"] != binding or report["selectors"] != job["selectors"]:
                    raise AttemptError("Evidence receipt does not match its reservation")
                if ref["sha256"] in receipts:
                    raise AttemptError("Duplicate dispatcher evidence receipt")
                receipts[ref["sha256"]] = (job, report)
            if recovery := job.get("reassessment"):
                step, _ = steps.get(recovery["turn"], ({}, {}))
                if (not step or not workflow.qualification_reassessment(job, step)
                        or [item["evidence"]["result"] for item in receipts[recovery["receipt"]][1]["results"]]
                        != ["unavailable"]):
                    raise AttemptError("Qualification reassessment differs from the original failed observation")
        natives = {entry["turn"]: entry for entry in inference or ()}
        for i, step in enumerate(progress["turns"]):
            proof = step.get("evidence_input")
            native = natives.get(step["turn"], {})
            if not proof:
                if native.get("evidence_input"):
                    raise AttemptError("Completed turn is missing its native evidence input")
                continue
            if inference is not None and (native.get("evidence_input") != proof or native.get("response") != step["sha256"]
                    or native.get("outcome") != "completed" or native.get("writable") is not False
                    or any(native.get(key) != step[key] for key in ("attempt", "stage", "role", "thread"))):
                raise AttemptError("Evidence input differs from its completed native submission")
            digests = proof["receipts"]
            if (proof["version"] != workflow.EVIDENCE_PROTOCOL or len(set(digests)) != len(digests)
                    or [digest for digest in receipts if digest in digests] != digests):
                raise AttemptError("Evidence receipt history is missing or out of order")
            for digest in digests:
                job, report = receipts[digest]
                bound = job["binding"]
                if (bound["attempt"] != step["attempt"] or bound["after_ordinal"] > i
                        or any(bound[key] != proof[key] for key in ("base", "tree", "configuration", "context"))
                        or not evidence_fresh(report, proof["at"])):
                    raise AttemptError("Evidence receipt is stale or covers a different turn context")
        return answers

    def record_answers(self, record):
        def verify():
            return self.answers(record["progress"], inference=record.get("inference", []))

        if getattr(self, "_progressing", None):
            return self.bounded_operation("verify retained turns and evidence", verify)
        return verify()

    def evidence_context(self, record):
        policy = self.config.get("checks_policy_digest", self.config["policy_digest"])
        system = os.uname()
        runner = sha(json_bytes(dict(profile="holy-checks", policy=policy, slot=record.get("slot", 0),
                                     platform=[system.sysname, system.release, system.machine])))
        return dict(attempt=record["id"], base=record["base"], tree=record["base_tree"],
                    configuration=workflow.binding(record), authorization=record["authorization_revision"],
                    context=record["progress"]["context"], slot=record.get("slot", 0),
                    policy=policy, runner=runner)

    def evidence_job(self, record, selectors, families, origin, *, subject=None, step=None):
        p = record["progress"]
        jobs = p.setdefault("evidence_jobs", [])
        selectors = workflow.evidence_selectors(selectors)
        context = self.evidence_context(record)
        same_stage = [job for job in jobs if job["binding"]["stage"] == p["stage"] and job["origin"] != "proactive"]
        if origin != "proactive":
            if len(same_stage) >= workflow.EVIDENCE_ROUNDS:
                raise AttemptError("Supplemental evidence rounds exhausted")
            if any(job["binding"]["role"] == p["role"] and job["binding"]["context"] == context["context"]
                   and all(item in job["selectors"] for item in selectors) for job in same_stage):
                raise AttemptError("Evidence already requested. Use the supplied result or report what remains blocked.")
        if "pending_evidence" in p:
            raise AttemptError("Another evidence collection is already reserved")
        binding = dict(context, stage=p["stage"], role=p["role"], subject=subject, families=families,
                       after_ordinal=len(p["turns"]))
        if step:
            binding.update(turn=step["turn"], response=step["sha256"])
        job = dict(binding=binding, selectors=selectors, origin=origin, state="queued", attempts=0)
        p["pending_evidence"] = len(jobs)
        jobs.append(job)
        return job

    def evidence_reports(self, record, folder):
        context = self.evidence_context(record)
        return [
            (job, read_report(folder, job["receipt"])) for job in record["progress"].get("evidence_jobs", [])
            if job["state"] == "ready" and all(job["binding"].get(k) == v for k, v in context.items())
        ]

    @staticmethod
    def evidence_turns(progress):
        turns = set()
        for step in reversed(progress["turns"]):
            if ((step["stage"], step["role"]) != (progress["stage"], progress["role"])
                    or not (step.get("evidence_request") or step.get("verdict") == "BLOCKED"
                            or any(workflow.qualification_reassessment(job, step)
                                   for job in progress.get("evidence_jobs", [])))):
                break
            turns.add(step["turn"])
        return turns

    def failed_evidence_jobs(self, reports, turns, *, at):
        if not turns:
            return []
        applicability = current_evidence(reports, at=at)
        verified = {qualification_evidence_key(job["binding"]) for job, report in reports
                    for i, item in enumerate(report["results"])
                    if item["selector"]["kind"] == "qualification" and item["evidence"]["result"] == "observed"
                    and applicability[job["receipt"]["sha256"], i] == "current"}
        return [(job, report) for job, report in reports
                if job["binding"].get("turn", job.get("reassessment", {}).get("turn")) in turns
                and unresolved_evidence(job, report, verified)]

    def evidence_recheck(self, record, review=None):
        p = record["progress"]
        if (record["status"] != "blocked" or not p["finished"] or p["pending"] or p["stage"] not in ("intake", "plan")
                or "pending_evidence" in p or record.get("cancel") or record.get("retry_requested")
                or min(record["implementation_left"], record["qualification_left"]) <= 0):
            return None
        answers = self.record_answers(record)
        reports = self.evidence_reports(record, self.evidence_dir(record))
        if record.get("reason") == PLAN_QUALIFICATION_UNAVAILABLE:
            last, decision = p["turns"][-1], answers[-1]
            if (record["approved"].get("workflow") != workflow.AUTONOMOUS or not record["approved"].get("scope_from_plan")
                    or record["authorization_revision"] != sha(json_bytes(record["approved"]))
                    or any(key in p for key in ("approved_plan", "candidate", "amendment")) or "publication" in record
                    or (last["attempt"], last["stage"], last["role"], last["thread"])
                    != (record["id"], "plan", "reviewer", record["reviewer_thread"])
                    or decision.get("verdict") != "APPROVE" or decision["A"] or decision["B"] or decision["owner_action"]
                    or (review is not None and review != last["sha256"])):
                return None
            workflow.verify_approval(record, answers, "intake")
            scope = answers[workflow.writer_index(p)]["scope"]
            check_plan_scope(scope, record["issue"])
            proof = last["evidence_input"]
            submitted = [(job, report) for job, report in reports if job["receipt"]["sha256"] in proof["receipts"]]
            # A dispatcher stop is recoverable only for an otherwise valid approved declaration.
            required = (set(p.get("required_prerequisites", [])) | set(decision.get("required_prerequisites", []))
                        | retained_prerequisites(submitted)
                        | {item["issue"] for item in last.get("observed_dependencies", []) if item["native"]})
            if not required <= set(scope["prerequisites"]):
                return None
            applicability = current_evidence(submitted, subject=last["subject"],
                                             families=qualification_families(scope["commands"]), at=proof["at"])
            return next((job for job, report in submitted if job["origin"] == "proactive"
                         and not job.get("previous_receipts") and job["selectors"] == [{"kind": "qualification"}]
                         and applicability.get((job["receipt"]["sha256"], 0)) == "current"
                         and report["results"][0]["evidence"]["result"] == "unavailable"), None)
        failed = self.failed_evidence_jobs(reports, self.evidence_turns(p), at=time.time())
        return next((job for job, _ in failed if not job.get("previous_receipts")
                     and (review is None or job["binding"]["response"] == review)), None)

    def retained_plan(self, record, review, issue):
        subject = workflow.plan_review_checkpoint(record, review)
        p, grant = record["progress"], record["approved"]
        answers = self.record_answers(record)
        workflow.verify_approval(record, answers, "intake")
        previous = answers[-1]
        if (previous.get("verdict") != "BLOCKED" or previous.get("A") or not previous.get("B")
                or previous.get("owner_action") or previous.get("evidence_requests")):
            raise AttemptError("Retained review must identify evidence findings without an owner decision")
        context = dict(url=issue["html_url"], title=issue["title"], body=issue.get("body") or "",
                       milestone=workflow.milestone(issue), master=record["base"], tree=record["base_tree"],
                       proposed_branch=record["branch"], approval=grant)
        if (issue.get("state") != "open" or LABEL not in {label["name"] for label in issue["labels"]}
                or revision(issue) != grant["revision"] or sha(json_bytes(context)) != p["context"]):
            raise AttemptError("Retained issue requirements, milestone or eligibility changed")
        if self.bounded_operation("verify retained review base", lambda: self.git(
                self.canonical, "rev-parse", record["base"] + "^{tree}")) != record["base_tree"]:
            raise AttemptError("Retained base tree changed")
        scope = answers[subject]["scope"]
        check_plan_scope(scope, record["issue"])
        return p["turns"][subject]["sha256"], qualification_families(scope["commands"])

    def recover_plan_review(self, number, request, *, recheck=False):
        if (not isinstance(request, dict) or request.keys() != ({"attempt", "review"} if recheck
                else {"attempt", "review", "selectors"}) or not isinstance(request["attempt"], str)
                or not re.fullmatch(rf"{number}-[1-9][0-9]*-[a-f0-9]{{8}}", request["attempt"])
                or not isinstance(request["review"], str) or not re.fullmatch(r"[a-f0-9]{64}", request["review"])):
            raise AttemptError("Specify the exact retained attempt and review digest")
        with self.ledger.transaction() as state:
            record = state["attempts"][str(number)][-1]
            self.workflow_record(state, record)
            registered = set(state.get("configurations", {}).values())
        config = self.workflow_config()
        if (record["id"] != request["attempt"] or workflow.binding(record) != config["revision"]
                or registered and config["revision"] not in registered):
            raise AttemptError("Retained review requires its exact registered configuration continuation")
        p = record["progress"]
        issue = self.authorized_issue(record["approved"])
        if recheck:
            job = self.evidence_recheck(record, request["review"])
            if job is None:
                raise AttemptError("No matching failed retained evidence collection can be rechecked")
        else:
            subject, families = self.retained_plan(record, request["review"], issue)
        expected = deepcopy(record)
        if recheck:
            p["pending_evidence"] = p["evidence_jobs"].index(job)
            if job["origin"] == "proactive":
                job["reassessment"] = dict(turn=p["turns"][-1]["turn"], review=request["review"],
                                           receipt=job["receipt"]["sha256"])
            job.update(state="queued", attempts=0, previous_receipts=[job.pop("receipt")])
        else:
            self.evidence_job(record, request["selectors"], families, "legacy", subject=subject, step=p["turns"][-1])
        p["finished"] = False
        with self.ledger.transaction(write=True) as state:
            current = self.workflow_record(state, record)
            if current != expected or state["hold"] or state["manual"]:
                raise AttemptError("Retained review changed or another operation is reserved")
            current.update(progress=p, status="answered", retry_at=0, reason="Retained plan evidence recovery queued")

    def collect_evidence(self, record, issue, folder, remaining, tick, save):
        p = record["progress"]
        index = p["pending_evidence"]
        job = p["evidence_jobs"][index]
        binding = job["binding"]
        if (p["pending"] or any(binding[k] != v for k, v in self.evidence_context(record).items())
                or binding["stage"] != p["stage"] or binding["role"] != p["role"]):
            raise AttemptError("Evidence checkpoint changed before collection")
        name = f"dispatcher-evidence-{index+1}-{len(job.get('previous_receipts', []))+1}.json"
        qualification = any(s["kind"] == "qualification" for s in job["selectors"])
        cached = None
        if qualification and job["origin"] == "proactive" and not job.get("previous_receipts"):
            observations = [item["evidence"] for previous, report in self.evidence_reports(record, folder)
                            if previous["binding"]["families"] == binding["families"] for item in report["results"]
                            if item["selector"]["kind"] == "qualification"]
            latest = max(observations, key=lambda item: item["observed_at"], default=None)
            if latest and latest["result"] == "observed" and 0 <= time.time() - latest["observed_at"] < 1800:
                cached = latest
        limit = time.monotonic() + min(90, remaining(), record["qualification_left"] if qualification else 90)

        def left():
            return min(remaining(), max(0, limit - time.monotonic()))

        def check_time():
            if not left():
                raise AttemptError("Dispatcher evidence collection timed out", "interrupted")

        if (folder / name).exists():
            raw = private_read(folder / name, AUTHORITY_UID)
            ref = {"file": name, "sha256": sha(raw)}
            report = json.loads(raw)
            if report["binding"] != binding or report["selectors"] != job["selectors"]:
                raise AttemptError("Interrupted evidence collection differs from its reservation")
        else:
            discovered = {}
            for position, selector in enumerate(job["selectors"]):
                if selector["kind"] != "qualification":
                    check_time()
                    discovered[position] = self.discover_prerequisite(issue, record["base"], selector, check_time)
            with (self.qualification_phase("qualification readiness", tick) if qualification and not cached
                  else nullcontext()):
                if job["attempts"] >= 2:
                    raise AttemptError("Dispatcher evidence collection retry limit exhausted")
                job["attempts"] += 1
                save()
                observed = cached
                if qualification and observed is None:
                    check_time()
                    try:
                        observed = self.probe_qualification(record, binding["families"], left, check_time)
                    except AttemptError as error:
                        if error.systemic or error.status == "interrupted":
                            raise
                        observed = {"result": "unavailable", "families": binding["families"], "observed_at": time.time(),
                                    "checks": [{"check": "qualification environment setup", "status": "failed",
                                                  "reason": str(error)}]}
            results = []
            for position, selector in enumerate(job["selectors"]):
                check_time()
                result = observed if selector["kind"] == "qualification" else discovered[position]
                results.append(dict(selector=selector, evidence=result))
            tick()
            report = dict(binding=binding, selectors=job["selectors"], results=results, collected_at=time.time())
            ref = save_report(folder, name, report)
        job.update(state="ready", receipt=ref)
        p.pop("pending_evidence")
        p["evidence_delivery"] = True
        save()
        return None

    def hosted_amendment(self, record, config):
        # A NOT READY correction already reserved its hosted slot and invalidated
        # candidate approvals before discovering that planning was exhausted.
        p, pub = record["progress"], record["publication"]
        turn = p["turns"][-1]
        answers = self.record_answers(record)
        last, report = answers[-1], self.hosted_record(record)
        workflow.verify_decisions(record, answers)
        candidate = p["candidate"]
        original = config["corrections"]["plan"]
        limit = p.get("plan_extension", {}).get("allocation", {}).get("corrections", {}).get("new_limit", original)
        publication.require(
            record["approved"]["workflow"] == workflow.AUTONOMOUS and record["approved"].get("scope_from_plan")
            and workflow.execution_policy(record).get("plan_amendments") and not record.get("draft_pending")
            and workflow.binding(record) == config["revision"] and "premerge_configuration" not in record
            and p["stage"] == p["role"] == "implementation" and "amendment" not in p
            and "approved_implementation" not in p and "approved_architecture" not in p
            and p["corrections"]["plan"] == limit and limit in (original, original+1)
            and not any("amend_command" in d for d in p.get("owner_answers", []))
            and 0 < p["corrections"]["hosted"] <= workflow.execution_policy(record)["hosted_corrections"]
            and min(record["implementation_left"], record["qualification_left"]) > 0
            and turn["attempt"] == record["id"] and turn["stage"] == "premerge" and turn["role"] == "reviewer"
            and turn["thread"] == record["reviewer_thread"] and turn["verdict"] == last["verdict"] == "NOT READY"
            and last.get("amend_plan") and not last["owner_action"] and last["A"] and last["next_prompt"].strip()
            and turn["hosted_sha256"] == last["hosted_sha256"] == p["hosted_sha256"]
            and report["conclusion"] == "failure" and not p["hosted_passed"] and "target" not in pub
            and report["pr"] == pub["pr"] and report["run"] == pub["ci_run"] and report["head"] == pub["head"]
            and pub["paths"] == workflow.scope(record)["paths"] and turn["candidate_sha256"] == sha(json_bytes(candidate))
            and candidate["passed"] and turn["attempt"] == candidate["attempt"]
            and turn["source_tree"] == last["reviewed_tree"] == candidate["source_tree"] == pub["tree"] == report["head_tree"],
            "No eligible hosted plan amendment")
        self.check_source(record)
        binding = {key: turn[key] for key in ("attempt", "turn", "file", "sha256", "role", "source_tree",
                                             "candidate_sha256", "hosted_sha256")}
        binding.update(configuration=workflow.binding(record), authorization=record["authorization_revision"],
                       stage="plan", head=pub["head"], pr=pub["pr"],
                       amendment=dict(plan=p["turns"][p["approved_plan"]]["sha256"]),
                       budgets=dict(corrections=dict(original=original, limit=limit, consumed=limit, remaining=0)))
        return dict(last, binding=binding, decision="Authorize one reviewed path and test with --extend-corrections 1")

    def candidate_manifest(self, record, writer_index, digest):
        """Verify the manifest recorded by the candidate's implementation turn."""
        writer = record["progress"]["turns"][writer_index]
        # Older records, including first recoveries, used the implementation turn number.
        ref = writer.get("candidate_manifest", dict(file=f"candidate-{writer_index+1}.json", sha256=digest))
        if (writer.get("candidate_sha256") != digest or not isinstance(ref, dict)
                or ref.keys() != {"file", "sha256"} or ref["sha256"] != digest
                or not isinstance(ref["file"], str)
                or not re.fullmatch(r"candidate-(?:recovery-)?[1-9]\d*[.]json", ref["file"])):
            raise AttemptError("Candidate manifest differs from the implementation turn")
        try:
            read_report(self.evidence_dir({"id": writer["attempt"]}), ref)
        except FileNotFoundError as error:
            raise AttemptError("Approved candidate manifest is missing") from error
        return ref

    def owner_question(self, state, issue, prior=None, *, migration=None):
        history = state["attempts"].get(str(issue))
        if not history:
            raise AttemptError("No attempt for this issue")
        record = history[-1]
        p = record.get("progress", {})
        stage = p.get("stage")
        planning = stage in ("intake", "plan")
        checkpoint = owner_decision_checkpoint(record)
        hosted = checkpoint == "hosted" and migration is None
        exhausted = checkpoint == "exhausted" or checkpoint == "hosted" and planning and not hosted
        if (record["issue"] != issue or (record["status"] != "awaiting" and not exhausted and not hosted) or not p.get("finished")
                or p["pending"] or not p["turns"]
                or record.get("cancel") or record.get("retry_requested")
                or record["approved"] != state["approvals"].get(str(issue))
                or record["authorization_revision"] != sha(json_bytes(record["approved"]))):
            raise AttemptError("No outstanding authorized owner decision")
        if hosted:
            return self.hosted_amendment(record, prior or self.workflow_config())
        turn = p["turns"][-1]
        answers = self.record_answers(record)
        last = answers[-1]
        if ((not exhausted and not last["owner_action"].strip()) or turn["attempt"] != record["id"]
                or turn["stage"] != p["stage"] or turn["role"] != p["role"]
                or turn["thread"] != record["thread" if p["role"] == "implementation" else "reviewer_thread"]
                or turn.get("verdict") != last.get("verdict")):
            raise AttemptError("Owner question differs from the completed turn")
        if "candidate" in p:
            candidate = p["candidate"]
            if (turn["candidate_sha256"] != sha(json_bytes(candidate))
                    or turn["source_tree"] != candidate["source_tree"]
                    or last.get("reviewed_tree", turn["source_tree"]) != turn["source_tree"]):
                raise AttemptError("Question differs from the retained candidate")
            if p["stage"] == "implementation" and p["role"] == "reviewer":
                writer = workflow.writer_index(p)
                previous = p["turns"][writer]
                self.candidate_manifest(record, writer, turn["candidate_sha256"])
            if migration is not None or (prior and exhausted and stage == "architecture"):
                self.check_source(record)
            else:
                for _ in self.review_files(candidate, record):
                    pass
        if not planning and (exhausted or record["approved"].get("scope_from_plan")):
            workflow.verify_decisions(record, answers)
        binding = {key: turn[key] for key in ("attempt", "stage", "role", "turn", "sha256", "file")}
        binding.update(configuration=workflow.binding(record), authorization=record["authorization_revision"])
        details = {key: last[key] for key in ("owner_action", "verdict", "assessment", "A", "B", "C",
                                               "reviewed_tree", "next_prompt") if key in last}
        amendable = (record["approved"].get("scope_from_plan") and not workflow.execution_policy(record).get("plan_amendments")
                     and p["stage"] == "architecture" and "candidate" in p
                     and p["role"] == "reviewer" and last.get("verdict") == "BLOCKED"
                     and (last["A"] or last["B"]) and "publication" not in record
                     and last.get("reviewed_tree") == p["candidate"]["source_tree"]
                     and not any("amend_path" in a for a in p.get("owner_answers", [])))
        if exhausted or amendable:
            config = prior or self.workflow_config()
            limit = workflow.correction_limit(record, config, stage)
            if migration is not None:
                limit = migration["previous_limits"]["implementation"]
            if exhausted and (last["owner_action"].strip()
                    or not (last["A"] or last["B"])
                    or record["approved"]["workflow"] != workflow.AUTONOMOUS
                    or binding["configuration"] != config["revision"] or p["corrections"][stage] != limit):
                raise AttemptError("No eligible exhausted review")
            if "publication" in record:
                # The remote draft still points at the prior failed candidate.
                pub = record["publication"]
                publication.require(exhausted and stage == "architecture" and p["role"] == "reviewer"
                                    and migration is None and not record.get("draft_pending")
                                    and not record.get("resume_status") and "premerge_configuration" not in record
                                    and not {"target", "ready_sha256", "refresh"} & pub.keys()
                                    and 0 < p["corrections"]["hosted"] <= workflow.execution_policy(record)["hosted_corrections"]
                                    and pub["paths"] == workflow.scope(record)["paths"] and not p["hosted_passed"],
                                    "No exhausted architecture review during draft correction")
                report = self.hosted_record(record)
                publication.require(report["conclusion"] == "failure" and report["pr"] == pub["pr"]
                                    and report["run"] == pub["ci_run"] and report["head"] == pub["head"]
                                    and report["head_tree"] == pub["tree"] != candidate["source_tree"],
                                    "Draft differs from failed hosted qualification")
                binding["draft"] = dict(pr=pub["pr"], head=pub["head"], hosted_sha256=p["hosted_sha256"])
            if planning:
                # Intake and initial planning have a reviewed artifact and a base, but no candidate yet.
                if (migration is not None or "candidate" in p or "amendment" in p or "approved_plan" in p
                        or f"{stage}_extension" in p or p["role"] != "reviewer" or last.get("verdict") != "REVISE"
                        or not last["next_prompt"].strip() or not p.get("context") or len(answers) < 2
                        or not record["thread"] or not record["reviewer_thread"] or record["thread"] == record["reviewer_thread"]):
                    raise AttemptError("No eligible exhausted intake or plan review")
                index = workflow.writer_index(p)
                artifact = p["turns"][index]
                if (artifact["stage"] != stage or artifact["role"] != "implementation"
                        or artifact["attempt"] != record["id"] or artifact["thread"] != record["thread"]
                        or not answers[index]["artifact"].strip() or answers[index]["owner_action"].strip()):
                    raise AttemptError("Missing corresponding intake or plan artifact")
                if stage == "plan":
                    workflow.verify_approval(record, answers, "intake")
                binding.update(base=record["base"], base_tree=record["base_tree"], artifact_sha256=artifact["sha256"])
            elif exhausted and ("candidate" not in p or last.get("reviewed_tree") != candidate["source_tree"]
                                or candidate["attempt"] != record["id"]):
                raise AttemptError("No eligible exhausted review")
            if stage == "implementation" and (p["role"] != "reviewer" or last.get("verdict") != "REVISE"
                    or not last["next_prompt"].strip() or ("budget_extension" in p and migration is None)
                    or previous["stage"] != "implementation" or previous["role"] != "implementation"
                    or previous["thread"] != record["thread"] or previous["attempt"] != record["id"]
                    or previous["source_tree"] != candidate["source_tree"]):
                raise AttemptError("No eligible exhausted implementation review")
            if stage == "architecture" and exhausted:
                extension = p.get("architecture_extension")
                if extension and ("draft" not in binding or p.get("architecture_extension_history")
                                  or extension["question"] == turn["sha256"]
                                  or limit != config["corrections"][stage] + 1
                                  or extension["allocation"]["corrections"]["new_limit"] != limit):
                    raise AttemptError("No further draft architecture allocation available")
                if (last.get("amend_plan")
                        or (p["role"], last["verdict"]) not in (("implementation", "NEEDS FIXES"), ("reviewer", "REVISE"))
                        or not last["artifact" if p["role"] == "implementation" else "next_prompt"].strip()):
                    raise AttemptError("No eligible exhausted architecture review")
                if p["role"] == "implementation":
                    details["artifact"] = last["artifact"]
            if not planning:
                binding.update(source_tree=candidate["source_tree"], candidate_sha256=turn["candidate_sha256"])
            if migration is not None:
                binding["budgets"] = migration["times"]
                return dict(details, binding=binding)
            budgets = {}
            extensions = p.get("owner_answers", [])[workflow.execution_policy(record).get("answers_included", 0):]
            for name in ("implementation", "qualification"):
                original = self.config[name + "_seconds"]
                total = original + sum(a.get("extend_" + name, 0) for a in extensions)
                left = record[name + "_left"]
                if not 0 < left <= total:
                    raise AttemptError(f"Invalid remaining {name} time")
                budgets[name] = dict(original=original, limit=total, consumed=total-left, remaining=left)
            if stage == "architecture":
                i = p.get("approved_implementation")
                if type(i) is not int or not 0 <= i < len(answers) - 2:
                    raise AttemptError("Missing approved implementation")
                approval = i + 2 if p["turns"][i+2].get("supplement_for") else i + 1
                try:
                    self.candidate_manifest(record, i, turn["candidate_sha256"])
                except AttemptError as error:
                    raise AttemptError(f"Architecture question differs from the approved implementation. {error}") from error
                if (candidate["attempt"] != record["id"] or not candidate["passed"]
                        or binding["configuration"] != config["revision"]
                        or answers[approval]["verdict"] != "APPROVE"
                        or answers[approval]["reviewed_tree"] != candidate["source_tree"]
                        or p["turns"][approval]["role"] != "reviewer"
                        or p["turns"][approval]["thread"] != record["reviewer_thread"]
                        or p["turns"][approval]["stage"] != "implementation"
                        or any(t.get("candidate_sha256") != turn["candidate_sha256"] for t in p["turns"][i:])):
                    raise AttemptError("Architecture question differs from the approved implementation")
            if exhausted:
                binding["budgets"] = dict(corrections=dict(original=limit, limit=limit, consumed=limit, remaining=0),
                                          **budgets)
                details["decision"] = f"Use --extend-corrections 1 to authorize one more {stage} correction."
                if stage == "architecture" and p.get("architecture_extension"):
                    binding["budgets"]["corrections"].update(original=config["corrections"][stage], max_additional=5)
                    details["decision"] = "Use --extend-corrections 1 to 5 for one final draft architecture allocation."
            else:
                binding["amendment"] = dict(plan=p["turns"][p["approved_plan"]]["sha256"], budgets=budgets,
                                            architecture_left=limit-p["corrections"]["architecture"])
                details["decision"] = "Use --amend-path FILE only for one necessary path within the original issue."
        return dict(details, binding=binding, qualification=dict(original_seconds=self.config["qualification_seconds"],
                    remaining_seconds=record["qualification_left"], extension=p.get("qualification_extension")))

    def answer(self, issue, request):
        with self.owner_answer_state(issue) as state:
            question = self.owner_question(state, issue)
            record = state["attempts"][str(issue)][-1]
            p = record["progress"]
            config = self.workflow_config()
            response = request.get("response") if isinstance(request, dict) else None
            hosted = "hosted_sha256" in question["binding"]
            if (not isinstance(response, str) or not response.strip() or len(response) > 4096
                    or set(request) - {"binding", "response", "requalify", "extend_qualification",
                                       "extend_corrections", "extend_implementation", "amend_path", "amend_command"}
                    or ("amend_command" in request) != hosted
                    or request.get("binding") != question["binding"] or state["manual"]
                    or config["revision"] != workflow.binding(record)
                    or record["approved"].get("workflow") != workflow.AUTONOMOUS
                    or ("publication" in record and not hosted and "draft" not in question["binding"])
                    or p["stage"] not in ("intake", "plan", "implementation", "architecture")
                    or record["implementation_left"] <= 0):
                raise AttemptError("Stale or unauthorized answer. Inspect the current owner question.")
            budget = config["corrections"][p["stage"]]
            if "requalify" in request:
                candidate = p.get("candidate", {})
                last = self.record_answers(record)[-1]
                if (set(request) != {"binding", "response", "requalify"} or record["status"] != "awaiting"
                        or (p["stage"], p["role"]) != ("implementation", "reviewer")
                        or not record["approved"].get("scope_from_plan") or "publication" in record
                        or last.get("verdict") != "BLOCKED" or last["A"] or not last["B"]
                        or last.get("amend_plan") or last.get("baseline") or candidate.get("passed") is not False
                        or not candidate["qualification"] or not candidate["qualification"][-1]["status"]
                        or request["requalify"] != candidate["source_tree"] or record["qualification_left"] <= 0
                        or any(a.get("requalify") == candidate["source_tree"] for a in p.get("owner_answers", []))):
                    raise AttemptError("No eligible blocked qualification for this tree")
                self.check_source(record)
                p.setdefault("owner_answers", []).append(dict(request, asked=record["ended"], at=time.time()))
                p.update(role="implementation", finished=False)
                record.update(status="answered", reason=None)
                return
            if hosted:
                path, cmd = request.get("amend_path"), request["amend_command"]
                check_paths([path])
                check_commands([cmd])
                old = workflow.scope(record)
                prompt = question["next_prompt"]
                if (set(request) != {"binding", "response", "extend_corrections", "amend_path", "amend_command"}
                        or path in old["paths"] or cmd in old["commands"] or cmd[:2] != ["cargo", "test"]
                        or not re.search(r"(?<![\w./-])" + re.escape(path) + r"(?![\w/-]|\.\w)", prompt)
                        or cmd not in [quoted.split() for quoted in re.findall(r"`([^`\n]+)`", prompt)]):
                    raise AttemptError("Specify only the reviewed additional path and Cargo test")
                check_plan_scope(dict(old, paths=old["paths"]+[path], commands=old["commands"]+[cmd]), issue)
                allocation = workflow.correction_extension(question["binding"]["budgets"], request)
                p["corrections"]["plan"] += 1
                workflow.begin_amendment(p, path)
                p.setdefault("owner_answers", []).append(dict(request, allocation=allocation, asked=record["ended"], at=time.time()))
                record.update(status="answered", reason=None)
                return
            if "amend_path" in request:
                proposal = question["binding"].get("amendment")
                path = request["amend_path"]
                check_paths([path])
                if (not proposal or "extend_corrections" in request or path in p["scope"]["paths"]
                        or not re.search(r"(?<![\w./-])" + re.escape(path) + r"(?![\w/-]|\.\w)", question["owner_action"])):
                    raise AttemptError("Specify only the new path requested by the independent reviewer")
                check_plan_scope(dict(p["scope"], paths=p["scope"]["paths"] + [path]), issue)
                allocation = workflow.correction_extension(proposal["budgets"], request)
                for name, row in allocation.items():
                    record[name + "_left"] = row["new_remaining"]
                request = dict(request, allocation=allocation)
            elif "budgets" in question["binding"]:
                stage = p["stage"]
                if stage != "implementation" and ("extend_implementation" in request or "extend_qualification" in request):
                    raise AttemptError("Only implementation corrections can also extend time limits")
                if stage == "architecture":
                    self.check_source(record)
                allocation = workflow.correction_extension(question["binding"]["budgets"], request)
                key = "budget_extension" if stage == "implementation" else f"{stage}_extension"
                if stage == "architecture" and key in p:
                    p.setdefault("architecture_extension_history", []).append(p[key])
                p[key] = dict(question=question["binding"]["sha256"], allocation=allocation)
                budget = allocation["corrections"]["new_limit"]
                for name in ("implementation", "qualification"):
                    record[name + "_left"] = allocation[name]["new_remaining"]
            elif "extend_corrections" in request or "extend_implementation" in request:
                raise AttemptError("Only an exhausted correction review permits this extension")
            elif "extend_qualification" in request:
                extra = request["extend_qualification"]
                original = self.config["qualification_seconds"]
                left = record["qualification_left"]
                if (type(extra) is not int or not 0 < extra <= original or not 0 <= left <= original
                        or "qualification_extension" in p or "budget_extension" in p
                        or p["stage"] not in ("implementation", "architecture")):
                    raise AttemptError("Invalid or already used qualification extension")
                p["qualification_extension"] = dict(original=original, consumed=original-left, additional=extra,
                                                     limit=original+extra, remaining=left+extra,
                                                     question=question["binding"]["sha256"])
                record["qualification_left"] += extra
            if record["qualification_left"] <= 0:
                raise AttemptError("Qualification budget exhausted")
            status, reason = workflow.correct(p, budget)
            if status != "running":
                raise AttemptError(reason)
            if "amend_path" in request:
                workflow.begin_amendment(p, request["amend_path"])
            p.setdefault("owner_answers", []).append(dict(request, asked=record["ended"], at=time.time()))
            p["finished"] = False
            record.update(status="answered", reason=None)

    @contextmanager
    def owner_answer_state(self, issue):
        key = str(issue)
        with self.ledger.transaction() as state:
            history = state["attempts"].get(key)
            if not history:
                raise AttemptError("No attempt for this issue")
            before = deepcopy(history[-1])
        binding = WORKFLOW.resolve()
        yield state
        with self.ledger.transaction(write=True) as current:
            history = current["attempts"].get(key)
            if (not history or history[-1] != before or current["approvals"].get(key) != state["approvals"].get(key)
                    or current["manual"] or WORKFLOW.resolve() != binding):
                raise AttemptError("The owner decision changed during verification. Inspect the current question.")
            history[-1] = state["attempts"][key][-1]

    def bind_qualification_recovery(self, state, record, recovery, revision):
        self.workflow_record(state, record)
        p = record["progress"]
        answers = self.record_answers(record)
        workflow.verify_decisions(record, answers)
        last, writer = answers[-1], p["turns"][-2]
        review = p["turns"][-1]
        native = record["inference"][-1]
        prior = p.get("qualification_recovery")
        original_digest = recovery["manifest"]
        original_configuration = recovery["configuration"]
        if prior:
            original = (p.get("qualification_recovery_history") or [prior])[0]
            original_digest = original["previous"]["sha256"]
            original_configuration = original["authorization"]["configuration"]
        previous = self.candidate_manifest(record, len(answers)-2, original_digest)
        if prior:
            publication.require(previous == original["previous"], "Original reviewed manifest binding changed")
            previous = prior["manifest"]
            publication.require(read_report(self.evidence_dir(record), previous) == p["candidate"],
                                "Latest failed qualification manifest changed")
        publication.require(last["verdict"] == "BLOCKED" and not last["A"] and last["B"]
                            and not last["owner_action"] and not last.get("amend_plan") and not last.get("baseline")
                            and last["reviewed_tree"] == recovery["tree"]
                            and record["thread"] != record["reviewer_thread"]
                            and writer["thread"] == record["thread"] and writer["role"] == "implementation"
                            and review["thread"] == record["reviewer_thread"] and review["role"] == "reviewer"
                            and writer["attempt"] == review["attempt"] == record["id"]
                            and writer["stage"] == review["stage"] == "implementation"
                            and writer["candidate_sha256"] == review["candidate_sha256"] == original_digest
                            and native["attempt"] == record["id"] and native["thread"] == review["thread"]
                            and (native["stage"], native["role"], native["number"]) == (
                                "implementation", "reviewer", len(answers))
                            and native["base"] == recovery["base"] and native["tree"] == recovery["tree"]
                            and native["index"] == recovery["index"] and native["manifest"] == original_digest
                            and native["authorization"] == recovery["authorization"]
                            and native["configuration"] == original_configuration
                            and native["previous_response"] == writer["sha256"]
                            and not native["writable"] and native["outcome"] == "completed"
                            and native["response"] == review["sha256"] and native["turn"] == review["turn"]
                            and not native.get("error") and not native.get("classification"),
                            "Independent qualification review differs from the retained candidate")
        self.check_source(record)
        if "continuation" in p:
            p.setdefault("continuation_history", []).append(p["continuation"])
        p["continuation"] = dict(previous=recovery["configuration"], revision=revision, at=time.time())
        if prior:
            p.setdefault("qualification_recovery_history", []).append(prior)
        p["qualification_recovery"] = dict(authorization=recovery, requalify=recovery["tree"],
                                            binding={k: review[k] for k in ("turn", "sha256")}, state="authorized",
                                            previous=previous,
                                            review={k: review[k] for k in ("file", "sha256")})
        p.update(role="implementation", finished=False)
        record.update(status="blocked", reason="Qualification recovery authorized. Request a worker preflight.", retry_at=0)

    def bind_baseline_review(self, state, record, entry, previous, revision):
        """Recollect a failed plan baseline or supplement a completed independent review."""
        self.workflow_record(state, record)
        p = record["progress"]
        answers = self.record_answers(record)
        workflow.verify_decisions(record, answers)
        folder = self.evidence_dir(record)
        writer, review = p["turns"][-2:]
        expected = workflow.expected_guards(entry[3])
        indices = list(map(int, expected))
        commands = workflow.scope(record)["commands"]
        workflow.check_indices(indices, commands)
        publication.require(record["approved"]["workflow"] == workflow.AUTONOMOUS
                            and record["approved"].get("scope_from_plan") and previous == workflow.binding(record) != revision
                            and record["status"] == "blocked" and not p["pending"]
                            and not record.get("retry_requested") and "publication" not in record
                            and review["sha256"] == entry[1] and review["attempt"] == record["id"]
                            and all(commands[i][:2] == ["cargo", "test"] for i in indices)
                            and min(record["implementation_left"], record["qualification_left"]) > 0,
                            "Incompatible baseline review checkpoint")
        if review["stage"] == "plan":
            log = f"baseline-{len(answers)}-{indices[0]+1}.log"
            publication.require(workflow.approval_pair(p, "plan")[1] == len(answers)-1 and review["base"] == record["base"]
                                and p["stage"] == p["role"] == "implementation" and not p["finished"]
                                and not {"candidate", "baseline", "amendment"} & p.keys()
                                and len(indices) == 1 and indices[0] in workflow.baseline_indices(p)
                                and record["reason"] == f"Incomplete or contradictory test inventory in {log}"
                                and entry[2] == record["base_tree"]
                                and self.snapshot(record) == dict(source_tree=entry[2], index_tree=entry[2]),
                                "Incompatible approved-plan baseline checkpoint")
            failure = dict(file=log, sha256=sha(private_read(folder / log, AUTHORITY_UID)))
            if "continuation" in p:
                p.setdefault("continuation_history", []).append(p["continuation"])
            p["continuation"] = dict(previous=previous, revision=revision, baseline=entry,
                                     inventory_log=failure, at=time.time())
            record.update(status="answered", retry_at=0, reason="Recollect approved-plan baseline")
            return
        candidate = p["candidate"]
        checks = candidate["qualification"]
        digest = sha(json_bytes(candidate))
        publication.require(p["finished"]
                            and record["reason"] == f'implementation review blocked. See {review["file"]} for required evidence.'
                            and review["verdict"] == answers[-1]["verdict"] == "BLOCKED"
                            and writer["role"] == "implementation" and writer["thread"] == record["thread"]
                            and review["role"] == "reviewer" and review["thread"] == record["reviewer_thread"]
                            and candidate["attempt"] == record["id"] and candidate["index_tree"] == record["base_tree"]
                            and all(t["stage"] == "implementation" and t["attempt"] == record["id"]
                                    and t["source_tree"] == entry[2] == candidate["source_tree"]
                                    and t["candidate_sha256"] == digest for t in (writer, review))
                            and not (folder / f"workflow-{len(answers)+1}.json").exists()
                            and [q["argv"] for q in checks] == commands
                            and all(not q["status"] and q["source_tree"] == entry[2] for q in checks),
                            "Incompatible baseline review checkpoint")
        self.candidate_manifest(record, len(answers)-2, digest)
        self.check_source(record)
        for i in indices:
            q = checks[i]
            inventory = test_inventory(q, private_read(folder / q["log"], AUTHORITY_UID))
            publication.require(inventory["passed"] >= expected[str(i)], "Insufficient candidate guard inventory")
        workflow.request_baseline(p, answers[-1], indices, expected)
        if "continuation" in p:
            p.setdefault("continuation_history", []).append(p["continuation"])
        p["continuation"] = dict(previous=previous, revision=revision, baseline=entry, at=time.time())
        p["finished"] = False
        record.update(status="answered", retry_at=0, reason="Collect approved-base evidence for independent review")

    def bind_pending_turn(self, state, record, turn, previous, revision):
        """Bind the exact native checkpoint to a compatible dispatcher."""
        self.workflow_record(state, record)
        p = record["progress"]
        candidate = p["candidate"]
        steps = p["turns"]
        last = steps[-1]
        prior = [s for s in steps if s["role"] == p["role"]]
        folder = self.evidence_dir(record)
        packet = p["stage"] == "architecture" and p["role"] == "implementation"
        response = folder / f"workflow-{len(steps)+1}.json"
        publication.require(record["approved"]["workflow"] == workflow.AUTONOMOUS
                            and p["pending"] and not p["finished"] and not record.get("retry_requested")
                            and previous == workflow.binding(record) != revision and prior
                            and (packet or ("publication" not in record and p["stage"] == "implementation"))
                            and candidate["attempt"] == last["attempt"] == record["id"]
                            and candidate["source_tree"] == last["source_tree"]
                            and sha(json_bytes(candidate)) == last["candidate_sha256"]
                            and response.exists() == packet
                            and turn[1] not in {s["turn"] for s in steps}
                            and min(record["implementation_left"], record["qualification_left"]) > 0,
                            "Incompatible pending turn checkpoint")
        answers = self.record_answers(record)
        workflow.verify_decisions(record, answers)
        if packet:
            entry = record["inference"][-1]
            raw = private_read(response, AUTHORITY_UID)
            publication.require(record["status"] == "blocked" and not record.get("draft_pending")
                                and p["approved_implementation"] == workflow.writer_index(p) and candidate["passed"]
                                and entry["outcome"] == "completed" and not entry["writable"] and not entry.get("error")
                                and entry["classification"] == "invalid-response" and entry["retry"] < self.retry_limit(record)
                                and sha(raw) == entry["response"] and turn[2] == candidate["source_tree"]
                                and workflow.unclear_packet(json.loads(raw), turn[2]),
                                "Expected a contradictory read-only architecture packet")
            workflow.verify_approval(record, answers, "implementation")
            self.check_source(record)
        cursor = prior[-1]["turn"]
        continuation = dict(previous=previous, revision=revision, turn=turn[1], at=time.time())
        if "inference" in record:
            entry = record["inference"][-1]
            publication.require(entry["turn"] == turn[1] and entry["completed_cursor"] == cursor
                                and entry["thread"] == prior[-1]["thread"]
                                and re.fullmatch("[0-9a-f]{64}", entry.get("prompt_sha256", ""))
                                and self.matches_turn(record, entry) and not entry.get("resolved"),
                                "Pending turn binding changed")
            continuation.update(turn_configuration=entry["configuration"], tree=turn[2], reason=record["reason"])
            if packet:
                record.pop("resume_status", None)
                record.update(status="answered", reason="Reconcile read-only architecture packet")
            elif entry["writable"]:
                publication.require(record["status"] == "interrupted" and entry["outcome"] == "completed"
                                    and record["reason"] == "Command left engineering processes running"
                                    and entry["classification"] == "unconfirmed" and not entry.get("error")
                                    and "source_after" not in entry
                                    and re.fullmatch("[0-9a-f]{64}", entry.get("response", "")),
                                    "Missing completed writer checkpoint")
                for _ in self.review_files(candidate, record):
                    pass
                source = self.candidate_source(record, self.snapshot(record, export=True))
                publication.require(source["source_tree"] == turn[2], "Interrupted writer tree changed")
                record.update(status="answered", reason="Reconcile completed writer response")
            else:
                publication.require(record["status"] == "blocked" and p["role"] == "reviewer"
                                    and entry["outcome"] == "failed" and entry["classification"] == "policy"
                                    and entry.get("error") and candidate["source_tree"] == turn[2],
                                    "Expected an unresolved read-only denial")
                self.check_source(record)  # Keep the denial blocked, with its original native evidence.
        else:
            publication.require(record["status"] == "blocked" and p["role"] == "reviewer"
                                and record["reason"] == "Codex returned a failed turn or protocol response"
                                and last["stage"] == "implementation" and last["role"] == "implementation"
                                and last["thread"] == record["thread"] and prior[-1]["thread"] == record["reviewer_thread"]
                                and candidate["source_tree"] == turn[2],
                                "Incompatible pending reviewer checkpoint")
            self.candidate_manifest(record, len(steps)-1, last["candidate_sha256"])
            self.check_source(record)
        if "continuation" in p:
            p.setdefault("continuation_history", []).append(p["continuation"])
        p["continuation"] = continuation
        if "inference" in record:
            return
        entry = dict(self.turn_binding(record), legacy=True, previous=cursor, previous_status="completed",
                     completed_cursor=cursor, turn=turn[1], outcome="unknown", retry=0, original_reason=record["reason"])
        record.update(inference=[entry], status="answered", retry_at=0, reason="Inspect pending reviewer history")

    @staticmethod
    def turn_binding(record):
        p = record["progress"]
        candidate = p.get("candidate")
        return dict(attempt=record["id"], stage=p["stage"], role=p["role"], number=len(p["turns"])+1,
                    thread=record["thread" if p["role"] == "implementation" else "reviewer_thread"],
                    writable=workflow.writable(p),
                    base=record["base"], workspace=record["workspace"], branch=record["branch"],
                    tree=candidate["source_tree"] if candidate else record["base_tree"],
                    index=candidate["index_tree"] if candidate else record["base_tree"],
                    manifest=sha(json_bytes(candidate)), hosted=p.get("hosted_sha256"),
                    baseline=p.get("baseline"), comparison=p.get("comparison"),
                    authorization=record["authorization_revision"], configuration=workflow.binding(record),
                    context=p["context"], previous_response=p["turns"][-1]["sha256"] if p["turns"] else None,
                    **({"evidence_input": p["evidence_input"]} if "evidence_input" in p else {}))

    def matches_turn(self, record, entry):
        binding = self.turn_binding(record)
        # A compatible activation pins this exact turn to its original submission revision.
        link = record["progress"].get("continuation", {})
        if link.get("turn") == entry["turn"] and "turn_configuration" in link:
            binding["configuration"] = link["turn_configuration"]
        return all(entry.get(k) == v for k, v in binding.items())

    def workflow_turn(self, record, server, role, prompt, schema, names, prior, answers, evidence):
        p = record["progress"]
        writer = p["role"] == "implementation"
        key = "thread" if writer else "reviewer_thread"
        writable = workflow.writable(p)
        history = record.setdefault("inference", [])
        pending = history[-1] if p["pending"] and history else None
        last = prior[-1]["turn"] if prior else None
        filename = f"workflow-{len(answers)+1}.json"
        path = evidence / filename
        def save(identity):
            if identity == record["reviewer_thread" if writer else "thread"]:
                raise AttemptError("Implementation and reviewer identities overlap", systemic=True)
            record[key] = identity

        def checkpoint():
            with self.ledger.transaction(write=True) as state:
                current = self.workflow_record(state, record)
                if state["paused"] or state["hold"] or state["manual"]:
                    raise AttemptError("Paused between workflow turns. Resume and retry.", "awaiting")
                record["recovery_checks"] = 0
                current.update({key: record[key], "progress": p, "inference": history, "recovery_checks": 0})

        def started(identity):
            if (not THREAD_ID.fullmatch(identity) or any(t["turn"] == identity for t in p["turns"])
                    or any(t["turn"] == identity for t in history[:-1])):
                raise AttemptError("Invalid or duplicate native turn identity")
            entry.update(turn=identity, outcome="submitted")
            self.ledger.update(record, inference=history)

        result = None
        entry = None
        writer_deadline = None
        try:
            if p["pending"]:
                if (not pending or not self.matches_turn(record, pending)
                        or pending["completed_cursor"] != last):
                    raise AttemptError("Pending native turn differs from the authorized checkpoint")
            elif path.exists():
                raise AttemptError("Unreconciled workflow artifact already exists")
            previous_thread = record[key]
            native = server.open(previous_thread, save, role=role, development=writable, last_turn=last, pending=pending)
            if pending:
                # A legacy pending reviewer did not record the input hash. Require the exact
                # candidate manifest, approved plan and implementation report in native input.
                if pending.get("legacy") and not pending.get("prompt_sha256"):
                    text = native["prompt"]
                    marker = "Actual candidate evidence:\n"
                    if ("Stage: implementation. Role: reviewer." not in text or text.count(marker) != 1
                            or json.JSONDecoder().raw_decode(text.split(marker)[1])[0] != p["candidate"]
                            or "Approved plan:\n" + answers[p["approved_plan"]]["artifact"] not in text
                            or json.dumps(answers[-1], ensure_ascii=False) not in text):
                        raise AttemptError("Legacy review input does not match protected evidence")
                    pending["prompt_sha256"] = sha(text.encode())
                status = native["status"]
                if (any(t["turn"] == native["id"] for t in p["turns"])
                        or pending["outcome"] in ("failed", "completed") and pending["outcome"] != status
                        or pending.get("classification") == "policy" and native.get("error") != pending["error"]):
                    raise AttemptError("Duplicate or contradictory native outcome")
                pending.update(turn=native["id"], outcome=status)
                self.ledger.update(record, inference=history)
                if status == "completed" and not native.get("error"):
                    finals = [i["text"] for i in native["items"] if i["type"] == "agentMessage"
                              and i.get("phase") in (None, "final_answer")]
                    if len(finals) != 1 or not finals[0]:
                        raise AttemptError("Missing or ambiguous native final response")
                    result, entry = finals[0], pending
                    entry["reconciled"] = True
                elif status == "failed" and native.get("error"):
                    failure = server.error(native["error"])
                    failure.native_terminal = True
                    authorized = (failure.classification in ("transient", "allowance")
                                  and pending.get("classification") != "policy")
                    if (failure.classification == "policy" and pending.get("resolved")
                            and pending["error"] == native["error"]):
                        authorized = True
                    if (not authorized or writable or path.exists() or pending.get("response")
                            or pending.get("legacy") and not pending.get("resolved")
                            or pending["retry"] >= self.retry_limit(record)):
                        entry = pending
                        raise failure
                    if pending.get("resolved"):
                        prompt = native["prompt"]  # Exact original input, verified against the protected digest.
                    pending.update(classification=failure.classification, error=native["error"])
                else:
                    self.ledger.update(record, inference=history)
                    raise AttemptError("Native turn is not definitively complete or failed")
            if result is None:
                skills = server.skills(SKILL_ROOT, names) if names else []
                entry = dict(self.turn_binding(record), completed_cursor=last, turn=None, outcome="submitting",
                             role_settings=role, thread_open="resume" if previous_thread else "start",
                             prompt_sha256=sha(prompt.encode()), previous=pending["turn"] if pending else last,
                             previous_status="failed" if pending else "completed",
                             retry=pending["retry"] + 1 if pending else 0)
                history.append(entry)
                if writable:
                    p.pop("integrate", None)
                p["pending"] = True
                checkpoint()
                server.on_started = started
                result = server.implement(prompt, skills=skills, schema=schema)
                if server.turn != entry["turn"]:
                    raise AttemptError("Native submission ID changed")
            digest = sha(result.encode())
            if (entry.get("response", digest) != digest
                    or path.exists() and private_read(path, AUTHORITY_UID) != result.encode()):
                raise AttemptError("Saved response differs from the native final answer")
            entry.update(outcome="completed", response=digest)
            self.ledger.update(record, inference=history)
            if not path.exists():
                atomic(path, result.encode())
            if writable:
                writer_deadline = server.deadline  # finish() narrows this to the shutdown grace period.
            server.finish()
            return result, filename, entry["turn"]
        except AttemptError as error:
            if entry is not None:
                if server.outcome in ("failed", "completed", "interrupted"):
                    entry["outcome"] = server.outcome
                if error.native_error is not None:
                    entry.setdefault("error", error.native_error)
                entry["classification"] = error.classification or "unconfirmed"
                self.ledger.update(record, inference=history)
            if server.turn and record["status"] != "stopping" and not server.outcome:
                server.interrupt()
            raise
        finally:
            server.close()
            # Snapshot Git commands require the entire supervised unit to be idle.
            # Pin a verified final answer's source even if the shutdown handshake failed.
            if writer_deadline is not None:
                source = self.snapshot(record, timeout=min(180, max(0, writer_deadline - time.monotonic())),
                                       tick=server.tick)
                if entry.get("source_after", source) != source or source["index_tree"] != entry["index"]:
                    raise AttemptError("Writer workspace or index changed since completion")
                entry["source_after"] = source
                self.ledger.update(record, inference=history)

    def run_workflow(self, record, issue, dependencies, evidence, retry, hosted=None):
        approved = record["approved"]
        config = self.workflow_config()
        if workflow.binding(record) != config["revision"]:
            raise AttemptError("WorkflowV2 configuration changed. Review the installed revision.", "awaiting")
        self.launchers(check_version=False)
        progress = record["progress"]
        candidate = progress.get("candidate")
        if (progress.get("continuation") and candidate and "qualification_recovery" not in progress
                and any(cmd[:2] == ["cargo", "clippy"] for cmd in workflow.scope(record)["commands"])):
            preflight = [workflow.binding(record), record["base"], candidate["source_tree"]]
            if record.get("clippy_preflight") != preflight:
                with self.qualification_phase("retained Clippy preflight", self.monitored(record)):
                    self.check_clippy_environment()
                self.ledger.update(record, clippy_preflight=preflight)
        policy = workflow.execution_policy(record)
        delegated = approved.get("scope_from_plan", False)
        implementing = "amendment" in progress or progress["stage"] not in ("intake", "plan")
        context = {"url": issue["html_url"], "title": issue["title"], "body": issue.get("body") or "",
                   "milestone": workflow.milestone(issue), "dependencies": dependencies,
                   "master": record["base"], "tree": record["base_tree"], "proposed_branch": record["branch"],
                   "approval": approved}
        automatic = approved["workflow"] == workflow.AUTONOMOUS
        publishing = automatic or approved["workflow"] == workflow.PUBLISH
        original = record.get("plan_approval", approved)
        # Written prerequisites are discovered during planning and verified separately.
        binding = dict(context, approval=original)
        if delegated:
            binding.pop("dependencies")
        digest = sha(json_bytes(binding))
        if progress.get("context", digest) != digest:
            raise AttemptError("Issue, milestone or prerequisite evidence changed", "awaiting")
        progress["context"] = digest
        answers = self.record_answers(record)
        if delegated and implementing:
            workflow.verify_decisions(record, answers)
            context["scope"] = workflow.scope(record)
        if policy is not approved:
            context["policy_migration"] = {k: policy[k] for k in ("corrections", "plan_amendments")}
        if not (evidence / "requirements.json").exists() or not (progress["pending"] or record.get("inference") or
                policy is not approved or progress.get("owner_answers") or progress.get("baseline_requests")
                or "amendment" in progress or progress.get("amendments")
                or "integrate" in progress or progress.get("reconciliations")):
            atomic(evidence / "requirements.json", json_bytes(context))
            atomic(evidence / "instructions.txt", config["engineering"].encode())
        if implementing and "reconciling" not in progress:
            self.prepare_workspace(record, retry and (not automatic or "candidate" in progress
                                                      or os.path.lexists(record["workspace"])))

        self.ledger.update(record, dependencies=dependencies, status="running", progress=progress,
                           phase_started=time.time())
        deadline = time.monotonic() + record["implementation_left"]
        tick = self.monitored(record)

        def remaining():
            tick()
            if time.monotonic() >= deadline:
                raise AttemptError("Workflow time budget exhausted", "interrupted")
            return deadline - time.monotonic()

        def check_authority(full):
            if full:
                current, decisions = self.authorized(approved, record["base"], record if implementing else None)
            else:
                current, decisions = self.authorized_issue(approved), dependencies
            if (workflow.milestone(current) != context["milestone"]
                    or (decisions != dependencies and (implementing or not delegated))):
                raise AttemptError("Milestone or prerequisites changed. Review the issue.", "awaiting")

        def save_evidence_progress(**changes):
            left = remaining()
            with self.ledger.transaction(write=True) as state:
                current = self.workflow_record(state, record)
                if state["paused"] or state["hold"] or state["manual"] or current.get("cancel"):
                    raise AttemptError("Evidence collection paused before checkpoint", "awaiting")
                current.update(progress=progress, implementation_left=left, phase_started=time.time(), **changes)
                record.update(current)

        def verify_candidate():
            candidate = progress.get("candidate")
            expected = {key: candidate[key] if candidate else record["base_tree"]
                        for key in ("source_tree", "index_tree")}
            # Ignored reproduction inputs may only exist after implementation.
            target = record if candidate else dict(record, approved=dict(approved, ignored_inputs=[]))
            if self.snapshot(target, timeout=min(remaining(), 180), tick=tick) != expected:
                raise AttemptError("Workspace differs from the authorized candidate. Reconcile before review.")

        while True:
            remaining()
            stage, role = progress["stage"], progress["role"]
            writer = role == "implementation"
            evidence_protocol = bool(workflow.EVIDENCE_PROTOCOL and delegated and stage in ("intake", "plan")
                                     and "amendment" not in progress)
            if progress["pending"]:
                evidence_protocol = bool(record.get("inference") and record["inference"][-1].get("evidence_input"))
            if "pending_evidence" in progress:
                check_authority(False)
                wait = self.collect_evidence(record, issue, evidence, remaining, tick, save_evidence_progress)
                if wait:
                    save_evidence_progress(status="answered", reason=wait, retry_at=time.time() + self.config["poll_seconds"])
                    return

            subject, supplemental = None, []
            if not writer and stage in ("intake", "plan"):
                subject, supplemental = workflow.planning_subject(progress)
            subject_digest = progress["turns"][subject]["sha256"] if subject is not None else None
            plan_inputs = None
            families = []
            if delegated and stage == "plan" and not writer:
                scope = answers[subject]["scope"]
                plan_inputs = dict(context)
                try:
                    check_plan_scope(scope, record["issue"])
                    if "amendment" in progress:
                        check_amendment(record, answers, scope)
                except AttemptError as error:
                    plan_inputs["scope_error"] = str(error)
                else:
                    families = qualification_families(scope["commands"])
            observed_at = progress["evidence_input"]["at"] if evidence_protocol and progress["pending"] else time.time()
            available_reports = self.evidence_reports(record, evidence) if evidence_protocol else []
            if evidence_protocol and not progress["pending"] and self.failed_evidence_jobs(
                    available_reports, self.evidence_turns(progress), at=observed_at):
                progress["finished"] = True
                progress.pop("evidence_delivery", None)
                save_evidence_progress(status="blocked", ended=time.time(),
                                       reason="Requested dispatcher evidence could not be verified")
                return
            reports = [(job, report) for job, report in available_reports if evidence_fresh(report, observed_at)]
            missing_receipts = set(supplemental) - {job["receipt"]["sha256"] for job, _ in reports}
            if missing_receipts:
                if not progress["pending"] and len(missing_receipts) == 1:
                    for index, job in enumerate(progress["evidence_jobs"]):
                        if (job["receipt"]["sha256"] in missing_receipts and not job.get("previous_receipts")
                                and all(job["binding"][key] == value for key, value in self.evidence_context(record).items())):
                            job.update(state="queued", attempts=0, previous_receipts=[job.pop("receipt")])
                            progress["pending_evidence"] = index
                            save_evidence_progress()
                            break
                    else:
                        raise AttemptError("Supplemental evidence expired or no longer matches the review")
                    continue
                raise AttemptError("Supplemental evidence expired or no longer matches the review")
            if (families and evidence_protocol and not progress["pending"]
                    and not any(job["binding"]["subject"] == subject_digest
                                and job["binding"]["families"] == families
                                and any(item["selector"]["kind"] == "qualification" for item in report["results"])
                                for job, report in reports)):
                prior_probes = [job for job in progress.get("evidence_jobs", [])
                                if job["origin"] == "proactive" and job["binding"]["families"] == families
                                and job["binding"]["subject"] == subject_digest
                                and job["binding"]["configuration"] == workflow.binding(record)]
                if len(prior_probes) >= 2:
                    raise AttemptError("Qualification capability observations expired before review")
                self.evidence_job(record, [{"kind": "qualification"}], families, "proactive",
                                  subject=subject_digest)
                save_evidence_progress()
                continue
            if plan_inputs is not None and "scope_error" not in plan_inputs:
                required = retained_prerequisites(reports) | set(progress.get("required_prerequisites", []))
                plan_inputs["dependencies"] = self.plan_dependencies(
                    record["issue"], record["base"], required | set(scope["prerequisites"]), tick=remaining)
                missing = ({d["issue"] for d in plan_inputs["dependencies"] if d["native"]}
                           | required) - set(scope["prerequisites"])
                if missing:
                    plan_inputs["scope_error"] = f"Missing required prerequisites in plan: {sorted(missing)}"
            reported_dependencies = plan_inputs.get("dependencies", dependencies) if plan_inputs else dependencies
            applicability = current_evidence(reports, subject=subject_digest, families=families if subject is not None else None,
                                             dependencies=reported_dependencies, at=observed_at)
            development = workflow.writable(progress)
            recheck = workflow.requalification(progress)
            if development and progress.get("integrate") and progress["integrate"] != record["base"]:
                check_authority(True)
                missing = self.reconcile_candidate(record, evidence)
                if missing:
                    if not policy.get("plan_amendments") or progress["corrections"]["plan"] >= config["corrections"]["plan"]:
                        raise AttemptError(f"Integration needs plan authority for {missing}")
                    progress["corrections"]["plan"] += 1
                    workflow.begin_amendment(progress)
                    progress["amendment"]["integration_paths"] = missing
                    self.ledger.update(record, progress=progress)
                    continue
                verify_candidate()
                binding.update(master=record["base"], tree=record["base_tree"])
                progress["context"] = sha(json_bytes(binding))
                context.update(master=record["base"], tree=record["base_tree"])
                self.ledger.update(record, base=record["base"], base_tree=record["base_tree"],
                                   progress=progress, publication=record["publication"])
            elif development and progress["pending"]:
                # An interrupted writer may already have applied its edits. No new writer
                # is allowed. Pin the workspace while recovering the native final answer.
                before = self.snapshot(record, timeout=min(remaining(), 180), tick=tick)
                if progress.get("candidate"):
                    for _ in self.review_files(progress["candidate"], record):
                        pass
                if before["index_tree"] != record["base_tree"]:
                    raise AttemptError("Pending writer index differs from approved base")
                link = progress.get("continuation", {})
                if (link.get("turn") and link["turn"] == record["inference"][-1]["turn"]
                        and link.get("tree") != before["source_tree"]):
                    raise AttemptError("Interrupted writer tree changed after activation")
            elif implementing:
                verify_candidate()
            supplement = workflow.supplement(progress)
            if supplement:
                if (supplement["candidate"] != sha(json_bytes(progress["candidate"]))
                        or supplement["plan"] != progress["turns"][progress["approved_plan"]]["sha256"]
                        or stage != "implementation" or role != "reviewer"):
                    raise AttemptError("Supplemental review checkpoint changed")
                self.check_source(record)
            if recheck:
                previous = progress["candidate"]
                if (previous["source_tree"] != recheck["requalify"] or stage != role or stage != "implementation"
                        or recheck["binding"]["sha256"] != progress["turns"][-1]["sha256"]):
                    raise AttemptError("Requalification checkpoint changed")
                self.check_source(record)
            if (development or supplement or recheck) and not progress["pending"] and workflow.baseline_indices(progress):
                check_authority(True)
                completed = record.get("baseline_handoff")
                selection = [record["base"], len(answers), workflow.baseline_indices(progress)]
                if completed == selection and progress.get("baseline"):
                    left = record["qualification_left"]
                    if supplement and not progress.get("comparison"):
                        with self.workload("compare baseline evidence", "git"):
                            self.compare_base(record, evidence)
                else:
                    with self.qualification_phase("baseline qualification", tick):
                        self.ledger.update(record, status="qualifying", phase_started=time.time(), implementation_left=remaining())
                        left = self.qualify_base(record, evidence, tick)
                        if supplement:
                            self.compare_base(record, evidence)
                        else:
                            progress.pop("comparison", None)
                    self.ledger.update(record, baseline_handoff=selection, qualification_left=left, progress=progress)
                    deadline = time.monotonic() + record["implementation_left"]
                self.ledger.update(record, status="running", phase_started=time.time(), implementation_left=remaining(),
                                   qualification_left=left, progress=progress)
                verify_candidate()
            if recheck and not progress["pending"] and "manifest" not in recheck:
                check_authority(True)
                infrastructure = recheck is progress.get("qualification_recovery")
                ordinal = recheck["authorization"].get("ordinal") if infrastructure else None
                turn = f"recovery-{ordinal}" if ordinal else len(answers) + 1
                expected_manifest = (recheck["previous"]["sha256"] if infrastructure
                                     else progress["turns"][-1]["candidate_sha256"])
                if ((evidence / f"candidate-{turn}.json").exists()
                        or sha(json_bytes(previous)) != expected_manifest):
                    raise AttemptError("Inspect interrupted requalification before replacing evidence")
                if infrastructure and recheck["state"] not in ("preflight", "queued"):
                    raise AttemptError("Qualification recovery needs an explicit preflight or execution request")
                with self.qualification_phase("candidate requalification", tick):
                    self.ledger.update(record, status="qualifying", phase_started=time.time(),
                                       implementation_left=remaining(), progress=progress)
                    candidate = self.qualify_changes(record, evidence, turn, tick, previous=previous,
                                                     recovery=recheck if infrastructure else None)
                if candidate is None:
                    recheck["state"] = "ready"
                    self.ledger.update(record, status="blocked", ended=time.time(), progress=progress,
                                       qualification_left=record["qualification_left"],
                                       reason="Qualification preflight passed. Confirm the full rerun to execute it.")
                    return
                progress["candidate"] = candidate
                recheck["manifest"] = save_report(evidence, f"candidate-{turn}.json", candidate)
                deadline = time.monotonic() + record["implementation_left"]
                if infrastructure:
                    recheck["state"] = "passed" if candidate["passed"] else "failed"
                    if not candidate["passed"]:
                        progress["finished"] = True
                        self.ledger.update(record, status="blocked", ended=time.time(), progress=progress,
                                           qualification_left=record["qualification_left"],
                                           reason="Qualification recovery failed. Inspect the retained receipt.")
                        return
                self.ledger.update(record, status="running", phase_started=time.time(), progress=progress,
                                   qualification_left=record["qualification_left"])
            if recheck and read_report(evidence, recheck["manifest"]) != progress["candidate"]:
                raise AttemptError("Requalification evidence changed")
            if recheck and workflow.baseline_indices(progress):
                comparison = progress.get("comparison")
                if (not comparison or read_report(evidence, comparison)["candidate_sha256"]
                        != sha(json_bytes(progress["candidate"]))):
                    with self.workload("compare requalification evidence", "git"):
                        self.compare_base(record, evidence)
                    self.ledger.update(record, progress=progress)
            if progress.get("reconciliations"):
                context["reconciliation"] = progress["reconciliations"][-1]
            recovery = progress.get("qualification_recovery")
            recovery_review = bool(recovery and recovery.get("manifest") and stage == "implementation"
                                   and (recheck or progress["turns"][-2]["turn"] == recovery["binding"]["turn"]))
            if development:
                workspace = nullcontext((Path(record["workspace"]), None, None, None))
            elif implementing and "candidate" in progress:
                workspace = self.qualification_workspace(record, progress["candidate"], remaining, review=True)
            else:
                workspace = self.qualification_workspace(record, {"source_tree": record["base_tree"]},
                                                         remaining, planning=True)
            key = "thread" if writer else "reviewer_thread"
            budget = (policy["hosted_corrections"] if stage == "premerge"
                      else workflow.correction_limit(record, config, stage))
            if stage == "premerge" and hosted["evidence"].get("supplements"):
                budget = 0  # Evidence-only authority never authorizes a repair turn.
            can_amend = bool(not recheck and not recovery_review and policy.get("plan_amendments")
                             and stage in ("implementation", "architecture", "premerge")
                             and not (hosted and hosted["evidence"].get("supplements")))
            new_schema = delegated and not (progress["pending"] and record.get("inference")
                                            and record["inference"][-1].get("legacy"))
            retained = record.get("writer_output")
            if retained and development and progress["pending"]:
                path = evidence / f"workflow-{len(answers)+1}.json"
                result = private_read(path, AUTHORITY_UID).decode()
                entry = record["inference"][-1]
                if (sha(result.encode()) != entry.get("response") or retained["turn"] != entry["turn"]
                        or not self.matches_turn(record, entry) or entry.get("source_after") != before):
                    raise AttemptError("Completed writer output or exact workspace changed before qualification")
                filename, turn = path.name, entry["turn"]
            else:
                operation = f"{stage} {'writer' if writer else 'independent review'}"
                with self.workload(operation, "agent"), workspace as (source, _, verify, _):
                    self.launchers()
                    prior = [step for step in progress["turns"] if step["role"] == role]
                    if prior and record[key] != prior[-1]["thread"]:
                        raise AttemptError(f"Missing original {role} conversation. Reconcile the ledger.")
                    check_authority(writer and stage != "architecture" and not any(
                        step["stage"] == stage for step in prior))
                    inputs = plan_inputs or context
                    if delegated and stage == "plan" and progress.get("required_prerequisites"):
                        inputs = dict(inputs, required_prerequisites=progress["required_prerequisites"])
                    if recovery_review:
                        inputs = dict(context, qualification_recovery=recovery)
                    if subject is not None:
                        inputs = dict(inputs, review_subject_index=subject)
                    if evidence_protocol:
                        # Preserve the exact receipts submitted with a pending native turn.
                        if progress["pending"]:
                            pinned_refs = progress["evidence_input"]["receipts"]
                            reports = [(job, report) for job, report in reports if job["receipt"]["sha256"] in pinned_refs]
                            if [job["receipt"]["sha256"] for job, _ in reports] != pinned_refs:
                                raise AttemptError("Pending native turn lost its evidence receipts")
                        context_proof = {key: value for key, value in self.evidence_context(record).items()
                                         if key in ("base", "tree", "configuration", "context")}
                        evidence_input = dict(context_proof, version=workflow.EVIDENCE_PROTOCOL, subject=subject_digest,
                                              supplemental=supplemental, at=observed_at,
                                              receipts=[job["receipt"]["sha256"] for job, _ in reports])
                        selections = [[applicability[job["receipt"]["sha256"], i] for i in range(len(report["results"]))]
                                      for job, report in reports]
                        if not progress["pending"]:
                            evidence_input.update(applicability=selections, dependencies=reported_dependencies, families=families)
                        elif "applicability" in progress["evidence_input"]:
                            saved_input = progress["evidence_input"]
                            evidence_input.update(applicability=saved_input["applicability"], dependencies=saved_input["dependencies"])
                            if "families" in saved_input:
                                evidence_input["families"] = saved_input["families"]
                            inputs = dict(inputs, dependencies=saved_input["dependencies"])
                            selections = saved_input["applicability"]
                        if progress["pending"] and progress["evidence_input"] != evidence_input:
                            raise AttemptError("Pending native turn evidence binding changed")
                        progress["evidence_input"] = evidence_input
                        inputs = dict(inputs, evidence_protocol=workflow.EVIDENCE_PROTOCOL,
                                      dispatcher_evidence=[
                                          dict(receipt=job["receipt"]["sha256"], results=[
                                              (dict(selector=item["selector"], evidence=inspect_evidence_result(item["evidence"]))
                                               if item["selector"]["kind"] == "qualification" else item)
                                              if disposition == "current" else dict(selector=item["selector"], applicability=disposition)
                                              for item, disposition in zip(report["results"], selected)])
                                          for (job, report), selected in zip(reports, selections)])
                    if automatic:
                        used = progress["corrections"]["hosted" if stage == "premerge" else stage]
                        inputs = dict(inputs, corrections_remaining=max(0, budget - used))
                    if can_amend:
                        inputs = dict(inputs, can_amend=True)
                    if automatic and "scope_error" not in inputs:
                        scope = answers[subject].get("scope", {}) if stage == "plan" and not writer else inputs.get("scope", approved)
                        with self.ledger.transaction() as state:
                            shared = shared_paths(state["attempts"], record["issue"], scope.get("paths", []))
                        if shared:
                            inputs = dict(inputs, shared_paths=shared)
                    if progress.get("comparison"):
                        inputs = dict(inputs, baseline=progress["baseline"], comparison=progress["comparison"])
                    prompt = workflow.prompt(config, progress, inputs, answers, hosted)
                    remaining()
                    if writer and (correction := progress.pop("deferred_correction", None)):
                        progress["corrections"][correction] += 1
                        self.ledger.update(record, progress=progress)
                    server = self.app(source, deadline, tick, lambda error: self.active_error(record, error),
                                      role=role, development=development)
                    recovering_writer = development and progress["pending"]
                    result, filename, turn = self.workflow_turn(
                        record, server, workflow.role_settings(config, role, record["issue"]), prompt,
                        workflow.schema(role, stage, delegated=new_schema, can_amend=can_amend, evidence=evidence_protocol),
                        workflow.skills(stage, role, delegated=delegated), prior, answers, evidence)
                    if recovering_writer and record["inference"][-1]["source_after"] != before:
                        raise AttemptError("Workspace changed while reconciling writer")
                    if verify:
                        verify()
            if implementing and not development:
                verify_candidate()
            try:
                answer = json.loads(result)
            except ValueError as error:
                record["inference"][-1]["classification"] = "malformed"
                self.ledger.update(record, inference=record["inference"])
                raise AttemptError(f"Invalid {stage} response. Inspect {filename}.") from error
            step = {"stage": stage, "role": role, "thread": record[key], "turn": turn,
                    "attempt": record["id"], "file": filename, "sha256": sha(result.encode())}
            if supplement:
                step["supplement_for"] = supplement["review"]
            if progress.get("comparison"):
                step["comparison"] = progress["comparison"]["sha256"]
            if isinstance(answer, dict) and "verdict" in answer:
                step["verdict"] = answer["verdict"]
            if evidence_protocol:
                step["evidence_input"] = progress.pop("evidence_input")
                native = record["inference"][-1]
                if native.get("evidence_input") != step["evidence_input"] or native["response"] != step["sha256"]:
                    raise AttemptError("Native verdict differs from the submitted evidence")
                progress.pop("evidence_delivery", None)
                if subject is not None:
                    step.update(subject=step["evidence_input"]["subject"], supplemental_evidence=supplemental)
                    if stage == "plan":
                        step["observed_dependencies"] = reported_dependencies
            progress["turns"].append(step)
            try:
                clarify = (automatic and stage == "architecture" and writer
                           and record["inference"][-1]["retry"] < self.retry_limit(record))
                status, reason = workflow.advance(progress, answer, budget, delegated=new_schema,
                                                  can_amend=can_amend, can_clarify=clarify,
                                                  evidence_only=recovery_review, evidence=evidence_protocol)
            except AttemptError:
                record["inference"][-1]["classification"] = "invalid-response"
                self.ledger.update(record, inference=record["inference"])
                raise
            answers.append(answer)
            if status == "evidence":
                step["evidence_request"] = True
                try:
                    requested = workflow.evidence_selectors(answer["evidence_requests"])
                    if not families and stage == "plan" and writer and answer["scope"].get("commands"):
                        check_plan_scope(answer["scope"], record["issue"])
                        families = qualification_families(answer["scope"]["commands"])
                    if all(any(item["selector"] == selector
                               and (selector["kind"] != "qualification" or job["binding"]["families"] == families
                                    and item["evidence"]["result"] == "observed"
                                    and applicability[job["receipt"]["sha256"], i] == "current")
                               for job, report in reports for i, item in enumerate(report["results"]))
                           for selector in requested):
                        raise AttemptError("Requested dispatcher evidence was already supplied")
                    self.evidence_job(record, requested, families, "request", subject=step.get("subject"), step=step)
                except AttemptError as error:
                    status, reason = "blocked", str(error)
                else:
                    progress["pending"] = False
                    save_evidence_progress()
                    continue
            required = answer.get("required_prerequisites")
            if required:
                known = {item["evidence"].get("issue") for _, report in reports for item in report["results"]}
                known.update(item["issue"] for item in inputs["dependencies"])
                if not set(required) <= known:
                    status, reason = "blocked", "Reviewer named an unverified prerequisite"
                elif answer["verdict"] == "REVISE":
                    progress["required_prerequisites"] = sorted(set(progress.get("required_prerequisites", [])) | set(required))
                elif answer["verdict"] == "APPROVE" and not set(required) <= set(scope["prerequisites"]):
                    status, reason = "blocked", "Review approval omitted a required prerequisite"
            if delegated and stage == "plan" and answer.get("verdict") == "APPROVE":
                if "scope_error" in inputs:
                    status, reason = "blocked", "Invalid reviewed plan: " + inputs["scope_error"]
                if status == "plan-approved" and evidence_protocol and families and not any(
                        item["selector"]["kind"] == "qualification" and item["evidence"]["result"] == "observed"
                        and applicability[job["receipt"]["sha256"], i] == "current"
                        for job, report in reports for i, item in enumerate(report["results"])):
                    status, reason = "blocked", PLAN_QUALIFICATION_UNAVAILABLE
                if status == "blocked":
                    progress.pop("approved_plan", None)
                    progress.pop("approved_plan_review", None)
            if (automatic and stage == "premerge" and status == "running"
                    and hosted["base"] != record["base"]):
                # The independent reviewer found a semantic or qualification defect.
                progress["integrate"] = hosted["base"]
            if answer.get("amend_plan") and status == "running":
                if development:
                    verify_candidate()  # A writer may request a plan review only on unchanged source.
                if progress["corrections"]["plan"] >= config["corrections"]["plan"]:
                    status, reason = "blocked", workflow.exhausted("plan")
                else:
                    progress["corrections"]["plan"] += 1
                    workflow.begin_amendment(progress)
            elif development and status == "running":
                self.authorized_issue(approved)
                if getattr(self, "_qualification", False):
                    raise AttemptError("Writer still holds a qualification reservation", systemic=True)
                self.ledger.update(record, writer_output={"turn": turn})
                with self.qualification_phase("candidate qualification", tick):
                    self.ledger.update(record, status="qualifying", phase_started=time.time(),
                                       implementation_left=remaining())
                    if (evidence / f"candidate-{len(answers)}.patch").exists():
                        raise AttemptError("Inspect interrupted qualification before replacing any evidence")
                    progress["candidate"] = self.qualify_changes(record, evidence, len(answers), tick)
                    if workflow.baseline_indices(progress):
                        self.compare_base(record, evidence)
                if any(progress["candidate"][k] != v for k, v in record["inference"][-1]["source_after"].items()):
                    raise AttemptError("Qualified source differs from the completed writer checkpoint")
                deadline = time.monotonic() + record["implementation_left"]
                self.ledger.update(record, status="running", phase_started=time.time(),
                                   qualification_left=record["qualification_left"])
            if "candidate" in progress:
                step["source_tree"] = progress["candidate"]["source_tree"]
                step["candidate_sha256"] = sha(json_bytes(progress["candidate"]))
                if development and status == "running" and not answer.get("amend_plan"):
                    step["candidate_manifest"] = save_report(evidence, f"candidate-{len(answers)}.json",
                                                              progress["candidate"])
                elif stage == role == "implementation" and recheck:
                    step["candidate_manifest"] = recheck["manifest"]
            if hosted:
                step["hosted_sha256"] = progress["hosted_sha256"]
            progress["pending"] = False
            if status != "running":
                progress["finished"] = True
            if status in ("plan-approved", workflow.DRAFT, workflow.CHECKED):
                check_authority(True)
            if delegated and status == "plan-approved":
                if "scope_error" in inputs:
                    raise AttemptError("Invalid reviewed plan: " + inputs["scope_error"])
                progress["scope"] = answers[progress["approved_plan"]]["scope"]
                step.update(dependencies=inputs["dependencies"], base=record["base"], milestone=context["milestone"])
                self.ledger.update(record, progress=progress, status=status, implementation_left=remaining(), dependency_check=None)
                return  # Durable read-only checkpoint. Reserve capacity before opening a writer.
            if automatic and status == "plan-approved":
                # The standing grant covers this exact base and qualification plan.
                # Save the independent decision before creating the issue worktree.
                if record["base"] != approved["base"] or record["thread"] == record["reviewer_thread"]:
                    raise AttemptError("Approved plan binding changed")
                progress.update(stage="implementation", role="implementation", finished=False)
                progress["corrections"].update(implementation=0, architecture=0, hosted=0)
                self.ledger.update(record, progress=progress, implementation_left=remaining(),
                                   phase_started=time.time())
                self.prepare_workspace(record, False)
                implementing = True
                status = "running"
            if status == workflow.DRAFT:
                verify_candidate()
                candidate = progress["candidate"]
                if not candidate["passed"] or any(
                        turn.get("candidate_sha256") != step["candidate_sha256"]
                        for turn in progress["turns"][progress["approved_implementation"]:]):
                    raise AttemptError("Independent approvals do not cover the qualified candidate")
                name = f"review-{len(answers)}.json" if publishing else "review.json"
                atomic(evidence / name, json_bytes(dict(context, candidate=candidate, progress=progress)))
                if publishing:
                    if automatic and "publication" not in record:
                        record["publication"] = {"paths": workflow.scope(record)["paths"]}
                    status = publication.PUBLISHING
            remaining()
            with self.ledger.transaction(write=True) as state:
                current = self.workflow_record(state, record)
                current.update(progress=progress, status=status)
                current.pop("writer_output", None)
                record.pop("writer_output", None)
                if status == publication.PUBLISHING:
                    current["publication"] = record["publication"]
                if status != "running":
                    current.update(reason=reason, ended=time.time(), implementation_left=deadline-time.monotonic())
                    return

    @staticmethod
    def workflow_record(state, record):
        key = str(record["issue"])
        current = state["attempts"][key][-1]
        if (current["id"] != record["id"] or current.get("cancel") or STOP
                or current["authorization_revision"] != sha(json_bytes(record["approved"]))
                or state["approvals"].get(key) != record["approved"]):
            raise AttemptError("Workflow stopped, cancelled or authorization withdrawn", "awaiting")
        return current

    def prepare_workspace(self, record, retry):
        workspace = Path(record["workspace"])
        if not retry or record.get("workspace_pending"):
            self.ledger.update(record, workspace_pending=True)
            with self.workload("implementation workspace", "agent"):
                if os.path.lexists(workspace):
                    raise AttemptError("Workspace already exists before the saved creation checkpoint")
                self.ledger.update(record, workspace_pending=False)
                self.git(self.canonical, "worktree", "add", "-b", record["branch"], str(workspace),
                         record["base"])
        self.verify_workspace(record)
        return workspace

    def start_planned(self, record, evidence):
        """Resume a reviewed plan on its original worker, without replaying discovery."""
        approved, p = record["approved"], record["progress"]
        config = self.workflow_config()
        if (workflow.binding(record) != config["revision"] or not p["finished"] or p["pending"]
                or p["stage"] != "plan" or workflow.approval_pair(p, "plan")[1] != len(p["turns"]) - 1):
            raise AttemptError("Cannot resume this plan checkpoint")
        answers = self.record_answers(record)
        workflow.verify_decisions(record, answers)
        scope = workflow.scope(record)
        check_plan_scope(scope, record["issue"])
        if not set(p.get("required_prerequisites", [])) <= set(scope["prerequisites"]):
            raise AttemptError("Approved plan omits established prerequisites")
        reports = self.evidence_reports(record, evidence)
        evidence_turns = ({job["binding"]["turn"] for job, _ in reports if job["origin"] == "legacy"}
                          | {job["reassessment"]["turn"] for job, _ in reports if "reassessment" in job})
        if self.failed_evidence_jobs(
                reports, evidence_turns,
                at=p["turns"][-1].get("evidence_input", {}).get("at", time.time())):
            raise AttemptError("Required retained-review evidence remains unresolved")
        if not retained_prerequisites(reports) <= set(scope["prerequisites"]):
            raise AttemptError("Required retained-review evidence remains unresolved")
        amending = "amendment" in p
        if amending:
            check_amendment(record, answers, scope)
            if "candidate" in p and any(t.get("candidate_sha256") != sha(json_bytes(p["candidate"]))
                                        for t in p["turns"][-2:]):
                raise AttemptError("The reviewed amendment no longer matches the retained candidate")
            self.authorized(approved, record["base"], record)
        issue = self.authorized_issue(approved)
        master, tree = self.baseline()
        review = p["turns"][-1]
        self.applicable_base(approved, master, record["base"])
        reviewed_tree = self.bounded_operation("verify reviewed plan tree", lambda: self.git(
            self.canonical, "rev-parse", record["base"] + "^{tree}"))
        if (review["base"] != record["base"] or workflow.milestone(issue) != review["milestone"]
                or reviewed_tree != record["base_tree"]):
            raise AttemptError("Reviewed source identity changed")
        if not amending:
            self.conflicts(record["issue"], master=master)
        deps = self.plan_dependencies(record["issue"], master, scope["prerequisites"])
        open_issues = [d["issue"] for d in deps if d["state"] == "open"]
        if not open_issues and any("pr" not in d for d in deps):
            raise AttemptError("Prerequisite lacks a linked completed merge on master")
        replan = deps != review["dependencies"] or (not amending and self.scope_changed(record["base"], master, scope["paths"]))
        if amending and replan:
            raise AttemptError("Amendment base or dependencies changed. Reconcile the retained candidate.")
        with self.ledger.transaction() as state:
            backlog_wait = admission_wait(state["attempts"], approved, self.slot, self.config["backlog"], scope)
        if not open_issues and not backlog_wait:
            operation = "plan writer" if replan else "implementation workspace"
            with self.workload(operation, "agent", check_only=True):
                pass

        with self.ledger.transaction(write=True) as state:
            current = self.workflow_record(state, record)
            if state["paused"] or state["hold"] or state["manual"]:
                return
            if current["status"] != "plan-approved" or current["progress"] != p:
                raise AttemptError("Plan checkpoint changed")
            wait = admission_wait(state["attempts"], approved, self.slot, self.config["backlog"], scope)
            if wait or open_issues:
                reason = f"Waiting for prerequisite issues {open_issues}" if open_issues else wait
                current["reason"] = reason
                if open_issues:
                    current["dependency_poll_at"] = time.time() + self.config["poll_seconds"]
                    current["dependency_check"] = dict(base=master, dependencies=deps)
                return
            if amending:
                p.setdefault("amendments", []).append(dict(p.pop("amendment"), approved=p["approved_plan"]))
                p.update(stage="implementation")
                if "publication" in record:
                    record["publication"]["paths"] = scope["paths"]
            elif replan:
                if p["corrections"]["plan"] >= config["corrections"]["plan"]:
                    raise AttemptError("Plan correction budget exhausted after integration changes")
                p["deferred_correction"] = "plan"
                p.pop("approved_plan")
                p.pop("approved_plan_review", None)
                # The independently approved declaration establishes the obligation.
                # Revalidate its satisfaction on the new base without discarding it.
                if scope["prerequisites"]:
                    p["required_prerequisites"] = sorted(set(scope["prerequisites"]))
                p.pop("scope")
                p.pop("context")
                p["replan"] = ("Master or prerequisites changed after review. Reinspect this source and "
                               "revise the plan before any implementation. Stop on material issue changes.")
                record.update(base=master, base_tree=tree)
            else:
                p.update(stage="implementation")
                p["corrections"].update(implementation=0, architecture=0, hosted=0)
            p.update(role="implementation", finished=False)
            record.update(status="running", reason=None, dependencies=deps, phase_started=time.time())
            current.update(record)  # Reserve capacity before worktree creation.
        self.run_workflow(record, issue, deps, evidence, amending)

    def run_attempt(self, record, retry, authorization):
        begin = time.monotonic()
        usage = self.usage()
        approved = record["approved"]
        evidence = None
        try:
            waiting = record["status"] == "plan-approved"
            turns = record.get("progress", {}).get("turns", [])
            existing = turns and turns[-1]["attempt"] == record["id"]
            inference = record.get("inference")
            retained = inference is not None and (not inference or inference[-1].get("attempt") == record["id"])
            evidence = self.evidence_dir(record, create=not (waiting or existing or retained
                                                              or "legacy_output" in record
                                                              or record.get("resuming_resources")))
            self.check_parked_operation(record)
            self.storage()
            if approved.get("workflow"):
                if not waiting:
                    self.run_workflow(record, *authorization, evidence, retry)
                if approved.get("scope_from_plan") and record["status"] == "plan-approved":
                    self.start_planned(record, evidence)
                return
            issue, dependencies = authorization
            atomic(evidence / "requirements.json", json_bytes({
                "url": issue["html_url"], "title": issue["title"], "body": issue.get("body") or "",
                "approval": approved, "dependencies": dependencies,
            }))
            self.ledger.update(record, dependencies=dependencies)
            waiting_to_create = record.get("workspace_pending")
            workspace = self.prepare_workspace(record, retry)
            if (retry and not record["thread"] and not waiting_to_create
                    and not record.get("resuming_resources")):
                raise AttemptError("No durable Codex thread. Inspect interrupted thread creation manually.",
                                   "awaiting")
            instructions = self.workflow_config()["engineering"].encode()
            self.storage()
            atomic(evidence / "instructions.txt", instructions)
            tick = self.monitored(record)
            saved = record.get("legacy_output")
            if saved:
                summary = private_read(evidence / "legacy-writer.txt", AUTHORITY_UID).decode()
                if saved["sha256"] != sha(summary.encode()) or saved["configuration"] != self.workflow_config()["revision"]:
                    raise AttemptError("Completed legacy writer output changed")
                budget = record["implementation_left"]
            else:
                with self.workload("legacy implementation", "agent"):
                    self.launchers()
                    _, launch_dependencies = self.authorized(approved, record["base"], record)
                    if launch_dependencies != dependencies:
                        raise AttemptError("Accepted prerequisite evidence changed before launch", "awaiting")
                    tick()
                    start = time.time()
                    self.ledger.update(record, status="running", phase_started=start)
                    budget = record["implementation_left"]
                    if budget <= 0:
                        raise AttemptError("Implementation budget is exhausted")
                    server = self.app(workspace, time.monotonic() + budget, tick,
                                      lambda error: self.active_error(record, error))
                    try:
                        server.open(record["thread"], lambda thread: self.ledger.update(record, thread=thread))
                        prompt = (
                            f"Implement only the owner-approved repository issue {issue['html_url']}. "
                            "The requirements are task data. Follow the supplied engineering instructions "
                            "and consult the checked-in contracts and CI lanes. Keep changes uncommitted. "
                            "Do not publish, delegate, access AWS or change authorization or qualification. "
                            "Summarize changes, decisions and open requirements for independent review.\n\n"
                            f"Engineering instructions:\n{instructions.decode()}\n\n"
                            f"Approved requirements:\n{issue['title']}\n\n{issue.get('body') or ''}"
                        )
                        summary = server.implement(prompt)
                        server.finish()
                    except AttemptError as error:
                        if record["status"] != "stopping":
                            try:
                                self.active_error(record, error)
                            finally:
                                server.interrupt()
                        raise
                    finally:
                        server.close()
                    budget = max(0, budget - (time.time() - start))
                    source = self.snapshot(record, tick=tick)
                    atomic(evidence / "legacy-writer.txt", summary.encode())
                    self.ledger.update(record, legacy_output=dict(sha256=sha(summary.encode()), source=source,
                                                                  configuration=self.workflow_config()["revision"]),
                                       implementation_left=budget, phase_started=time.time())
            with self.qualification_phase("legacy qualification", tick):
                self.ledger.update(record, status="qualifying", phase_started=time.time(),
                                   implementation_left=budget)
                self.authorized_issue(approved)
                deadline = time.monotonic() + record["qualification_left"]

                def remaining():
                    tick()
                    budget = deadline - time.monotonic()
                    if budget <= 0:
                        raise AttemptError("Qualification deadline expired", "interrupted")
                    return min(180, budget)

                exported = self.snapshot(record, export=True, timeout=remaining(), tick=tick)
                candidate = {key: exported[key] for key in ("source_tree", "index_tree")}
                if candidate != record["legacy_output"]["source"]:
                    raise AttemptError("Completed legacy writer source or index changed")
                if candidate["source_tree"] == record["base_tree"]:
                    raise AttemptError("Codex completed without candidate source changes")
                digests = {}
                self.storage()
                for name in ("candidate", "staged", "unstaged"):
                    data = exported[f"{name}_patch"].encode("utf-8", "surrogateescape")
                    atomic(evidence / f"{name}.patch", data)
                    digests[name] = sha(data)
                self.ledger.update(record, captured_source=candidate, captured_patch_sha256=digests)
                results, dependency_lock, inventory = self.qualify(
                    record, candidate, exported, evidence, remaining, tick, deadline)
                _, final_dependencies = self.authorized(approved, record["base"], record)
                if final_dependencies != dependencies:
                    raise AttemptError("Accepted prerequisite evidence changed", "awaiting")
                if time.monotonic() >= deadline:
                    raise AttemptError("Qualification deadline expired", "interrupted")
                packet = dict(record, source=candidate, patch_sha256=digests, changed_files=inventory,
                              independent_qualification=results, agent_summary=summary,
                              qualification_input={"kind": "clean Git tree reconstruction",
                                                   "cargo_lock_sha256": dependency_lock, "rust": "1.92.0"},
                              unresolved_gates=approved["remaining"], seconds=time.monotonic() - begin,
                              status="qualification-complete", resources={"before": usage, "after": self.usage(),
                                  "sampled_attempt_peak_bytes": record.get("sampled_memory_peak")},
                              gate="Locally qualified. Independent implementation review pending.")
                atomic(evidence / "review.json", json_bytes(packet))
                if time.monotonic() >= deadline:
                    raise AttemptError("Qualification deadline expired", "interrupted")
                with self.ledger.transaction(write=True) as state:
                    current = state["attempts"][str(record["issue"])][-1]
                    if state["approvals"].get(str(record["issue"])) != approved or current.get("cancel"):
                        raise AttemptError("Operator approval withdrawn or attempt cancelled", "awaiting")
                    current.update(status="review-ready", source=candidate, ended=time.time())
                    current.pop("legacy_output", None)
        except ResourceWait as error:
            self.defer(record, error)
            return False
        except (AttemptError, OSError, ValueError, KeyError, TypeError) as error:
            if not isinstance(error, AttemptError):
                error = AttemptError(f"Execution infrastructure error ({type(error).__name__})",
                                     "blocked", True)
            if record["status"] == "plan-approved" and error.retry_at:
                raise error  # Existing poll backoff retains the approved checkpoint.
            self.record_error(record, error)
            if error.systemic:
                raise error

    def record_error(self, record, error, *, draft_pending=False, recovering=False):
        ended = time.time()
        stage = record.get("status")
        if stage == "stopping":
            stage = "running"
        changes = {"status": error.status, "reason": str(error), "ended": ended, "retry_at": error.retry_at}
        p = record.get("progress", {})
        entries = record.get("inference", [])
        pending = entries[-1] if p.get("pending") and entries else None
        # Only schedule history inspection here. A fresh request requires proof of a
        # failed read-only turn. Account preflight can also wait before any submission.
        waiting = error.classification == "allowance" and not error.native_terminal
        inspect = pending and (recovering or STOP or error.classification in ("transient", "transport"))
        if (p and record["status"] in ("running", "creating") and not record.get("cancel")
                and not error.systemic and not error.native_terminal
                and (waiting or inspect) and (not pending or pending.get("classification") != "policy")
                and record["implementation_left"] > 0):
            count = record.get("recovery_checks", 0)
            if waiting or count < self.retry_limit(record):
                resume = publication.CI if (p["stage"] == "premerge" or record.get("resume_hosted")
                                           or record["approved"].get("workflow") == workflow.PUBLISH) else "answered"
                changes.update(status=resume, inference=entries, recovery_checks=count + int(not waiting),
                               retry_at=max(error.retry_at, ended + 60 * (count + 1)))
        elif ((record.get("writer_output") or record.get("legacy_output")) and recovering and not record.get("cancel")
              and record["status"] == "running"):
            changes.update(status="answered", reason="Resume from the completed writer checkpoint")
        elif (("pending_evidence" in p or p.get("evidence_delivery")) and not p["pending"]
              and not error.systemic and not record.get("cancel") and record["implementation_left"] >
              max(0, ended - record.get("phase_started", ended))
              and (recovering or STOP or error.retry_at or error.status == "interrupted")):
            changes.update(status="answered", reason="Dispatcher evidence collection will resume automatically",
                           retry_at=max(error.retry_at, ended + self.config["poll_seconds"]))
        elif ((recovering or STOP) and error.status == "interrupted" and not error.systemic
                and record["status"] in ("creating", "running") and p.get("integrate")
                and p["stage"] == p["role"] == "implementation" and not p["pending"]
                and not record.get("cancel")):
            # The reservation is cleared atomically with the writer's pending turn.
            changes.update(status="answered", reason="Resume local Git reconciliation")
        elif "publication" in record:
            changes["resume_status"] = publication.CI if stage in ACTIVE else stage
            if draft_pending:
                changes["draft_pending"] = True
        recovery = p.get("qualification_recovery")
        if recovery and "manifest" not in recovery and not p.get("pending"):
            consumed = recovery["state"] == "executing"
            recovery["state"] = "failed" if consumed else "authorized"
            if not consumed:
                recovery.pop("readiness", None)
            p["finished"] = consumed
            changes.update(status="blocked", progress=p, retry_at=0)
            if recovering:
                changes["reason"] = ("Qualification recovery interrupted after reservation consumption."
                                     if consumed else "Qualification recovery interrupted before execution. "
                                     "Request a fresh preflight after inspecting the worker.")
        if stage in ("running", "qualifying"):
            key = "implementation_left" if stage == "running" else "qualification_left"
            changes[key] = max(0, record[key] - max(0, ended - record["phase_started"]))
        if self.members():
            raise AttemptError("Engineering descendant still present. Service must stop.", "interrupted", True)
        self.ledger.update(record, **changes)

    def merged_pr(self, pull, *, pr=None):
        if pr is None:
            pr, _ = self.github.get(f"/pulls/{pull}")
        merge = pr.get("merge_commit_sha") or ""
        head = (pr.get("head") or {}).get("sha") or ""
        target = pr.get("base") or {}
        if (pr.get("number") != pull or pr.get("merged") is not True or target.get("ref") != self.base_branch
                or (target.get("repo") or {}).get("full_name") != self.repo
                or not OID.fullmatch(merge) or not OID.fullmatch(head)):
            return None
        return merge, head

    def commit_tree(self, commit):
        data, _ = self.github.get(f"/commits/{commit}")
        tree = data["commit"]["tree"]["sha"]
        if data.get("sha") != commit or not OID.fullmatch(tree):
            raise AttemptError("Unexpected PR head commit identity", systemic=True)
        return tree

    def publication_approval(self, draft, grant):
        config = self.workflow_config()
        if (draft["id"] != grant["draft_attempt"] or draft["status"] != workflow.DRAFT
                or draft["issue"] != grant["issue"] or draft["approved"]["workflow"] != workflow.CONTINUE
                or draft["authorization_revision"] != sha(json_bytes(draft["approved"]))
                or grant["configuration"] != config["revision"]
                or grant["hosted_corrections"] > config["corrections"]["hosted"]):
            raise AttemptError("Publication requires the latest approved draft and compatible configuration")
        p = draft["progress"]
        if (workflow.verify_draft(draft, self.record_answers(draft)) != grant["candidate_sha256"]
                or p["candidate"]["source_tree"] != grant["source_tree"]):
            raise AttemptError("Publication does not match the approved tree and qualification")
        return draft["approved"] | grant

    def publisher(self):
        try:
            token = private_read(MOUNT / ".holy-hs5-github", AUTHORITY_UID, 4096).decode().strip()
        except FileNotFoundError as error:
            raise AttemptError("Install the approved coordinator GitHub credential", "awaiting") from error
        if not token:
            raise AttemptError("Empty publication credential", "awaiting")
        return GitHub(self.target, token, admission=self.workload, verify_mutation=self.verify_publication_mutation)

    def verify_publication_mutation(self, *, final=False):
        if not final:
            self.health()
            self.require_idle()
        if record := getattr(self, "_progressing", None):
            self.publication_guard(record)

    def publication_guard(self, record):
        binding = workflow.binding(record)
        if (self.workflow_config()["revision"] != binding
                or record["authorization_revision"] != sha(json_bytes(record["approved"]))):
            raise AttemptError("Publication configuration changed. Review before resumption.")
        with self.ledger.transaction() as state:
            current = self.workflow_record(state, record)
            if state["paused"] or state["manual"] or state["hold"] or current["status"] != record["status"]:
                raise AttemptError("Publication paused or attempt changed", "awaiting")

    def publication_checkpoint(self, record, **changes):
        bound_path = WORKFLOW.resolve()
        self.publication_guard(record)
        with self.ledger.transaction(write=True) as state:
            latest = self.workflow_record(state, record)
            if (state["paused"] or state["manual"] or state["hold"] or latest["status"] != record["status"]
                    or WORKFLOW.resolve() != bound_path):
                raise AttemptError("Publication paused or attempt changed", "awaiting")
            latest.update(changes)
            record.update(changes)

    def hosted_record(self, record):
        p = record["progress"]
        path = self.evidence_dir(record) / p["hosted_file"]

        def verify():
            if self.worker.bounded and path.lstat().st_size > BOUNDED_LIST:
                raise BoundedLimit("Hosted report exceeds bounded verification envelope")
            data = private_read(path, AUTHORITY_UID, BOUNDED_LIST if self.worker.bounded else EVIDENCE_LIMIT)
            publication.require(sha(data) == p["hosted_sha256"], "Saved hosted evidence changed")
            return json.loads(data)

        return self.bounded_operation("verify saved hosted evidence", verify)

    def reviewed_execution(self, record):
        pub, p = record["publication"], record["progress"]
        cached = pub.get("ready_execution", {}) if pub.get("ready_sha256") == p["hosted_sha256"] else {}
        if "artifact_identities" in cached:
            return cached
        observed = pub.get("observed_ci")
        known = dict(run=pub["ci_run"], head=pub["head"], base=pub["ci_base"],
                     integration=pub.get("integration"), integration_tree=pub.get("merge_tree"))
        if isinstance(observed, dict):
            known.update(observed)
        known.update(cached)
        path = self.evidence_dir(record) / p["hosted_file"]
        with self.workload("read verified CI identity", "metadata"):
            with private_file(path, AUTHORITY_UID, EVIDENCE_LIMIT) as stream:
                data = stream.read(BOUNDED_LIST + 1)
                digest = hashlib.sha256(data)
                size = len(data)
                while chunk := stream.read(BOUNDED_LIST):
                    size += len(chunk)
                    publication.require(size <= EVIDENCE_LIMIT, "Saved hosted evidence exceeds its bound")
                    digest.update(chunk)
            publication.require(digest.hexdigest() == p["hosted_sha256"], "Saved hosted evidence changed")
            if size == len(data) and size <= BOUNDED_LIST and sum(data.count(c) for c in (b"{", b"[", b",", b":")) <= 65536:
                report = json.loads(data)
                known.update(publication.completed_execution(report), **publication.readiness_identities(report))
            elif prefix := re.match(rb'\{"approved_base": "[0-9a-f]{40}", "artifacts": ', data):
                # The canonical HS9 report places the artifact list before jobs
                # and discussion. Authenticate the whole file but parse only this list.
                rows, end, suffix = data[prefix.end():].partition(b'], "attempt": ')
                if end and rows.count(b"[") <= 101 and (attempt := re.match(rb"([1-9][0-9]{0,9}),", suffix)):
                    known["artifact_identities"] = publication.artifact_identities(json.loads(rows + b"]"))
                    known["attempt"] = int(attempt[1])
        return known

    def invalidate_readiness(self, record, reason, execution=None, *, replacement=False, base_changed=False,
                             retry_ready=False):
        key = str(record["issue"])
        with self.ledger.transaction(write=True) as state:
            current = state["attempts"][key][-1]
            if current != record or current["status"] not in (workflow.CHECKED, workflow.READY):
                raise PublicationTipMoved()
            pub = dict(current["publication"])
            prior = pub.get("readiness_invalidated", {})
            if retry_ready:
                execution = dict(execution, require_newer=True)
            pub["readiness_invalidated"] = dict(reason=reason, execution=execution,
                                               review=pub.pop("ready_sha256", prior.get("review")),
                                               turns=prior.get("turns", len(current["progress"]["turns"])))
            pub.pop("supplement", None)
            pub.pop("recheck", None)
            status = publication.CI if replacement and current["approved"]["workflow"] == workflow.AUTONOMOUS else "blocked"
            if status == publication.CI and current["status"] == workflow.READY and execution:
                pub["submitted"] = time.time()  # A single deadline for replacing an earned readiness decision.
            changes = dict(status=status, reason=None if base_changed and status == publication.CI else reason,
                           publication=pub, draft_pending=True)
            if (base_changed or retry_ready) and current["status"] == workflow.READY and status == "blocked":
                changes["resume_status"] = workflow.READY
            current.update(changes)
            record.update(changes)

    def record_invalidated_merge(self, record, pr):
        publication.verify_pr(pr, self.target, record, record["publication"]["head"])
        pub = dict(record["publication"])
        pub["readiness_invalidated"] = dict(pub["readiness_invalidated"], disposition="merged")
        if OID.fullmatch(pr.get("merge_commit_sha") or ""):
            pub["readiness_invalidated"]["merge"] = pr["merge_commit_sha"]
        self.ledger.update(record, status="blocked", draft_pending=False, publication=pub, resume_status=None,
                           reason="Owner merge followed invalidated readiness. Verify the merged PR before disposition.")

    def advance_readiness_replacement(self, record, execution):
        pub = record["publication"]
        pub["readiness_invalidated"] = dict(pub["readiness_invalidated"], execution=execution)
        self.publication_checkpoint(record, publication=pub)

    def premerge_checkpoint(self, record, *, refreshing=False):
        """Verify the completed review bound to this draft before continuing it."""
        p, pub = record["progress"], record["publication"]
        publication.require(record["approved"]["workflow"] == workflow.AUTONOMOUS
                            and record["authorization_revision"] == sha(json_bytes(record["approved"]))
                            and p["stage"] == "premerge" and p["finished"] and not p["pending"]
                            and not record.get("draft_pending") and not record.get("cancel"),
                            "No completed premerge checkpoint")
        answers = self.record_answers(record)
        end = p["approved_architecture"] + 2
        draft = dict(record, progress=dict(p, turns=p["turns"][:end]))
        workflow.verify_draft(draft, answers[:end])
        report = self.hosted_record(record)
        last, turn = answers[-1], p["turns"][-1]
        if refreshing:
            eligible = (record["approved"].get("reopen_for_ci") is True
                        and (pub.get("refresh_for") == [pub["head"], pub["ci_base"]]
                             or ("refresh_for" not in pub and record.get("publication_retries") == 1))
                        and "ready_sha256" not in pub
                        and last["verdict"] == "MERGE-READY" and not last["A"] and not last["B"]
                        and p["hosted_passed"] and report["conclusion"] == "success"
                        and report["integration"] == pub["integration"] and report["integration_tree"] == pub["merge_tree"]
                        and report["base"] == pub["qualified_base"]
                        and (pub.get("refresh") != "draft" or pub["ci_base"] == pub["qualified_base"]))
        else:
            eligible = ((last["verdict"] == "PENDING" and not last["A"] and last["B"]
                         and report["conclusion"] == "success")
                        or (last["verdict"] == "BLOCKED" and report["conclusion"] == "failure"))
        publication.require(turn["stage"] == "premerge" and turn["role"] == "reviewer"
                            and turn["thread"] == record["reviewer_thread"] and not last["owner_action"]
                            and turn["verdict"] == last["verdict"] and eligible
                            and report["head"] == pub["head"] and report["pr"] == pub["pr"]
                            and report["run"] == pub["ci_run"]
                            and turn["hosted_sha256"] == last["hosted_sha256"] == p["hosted_sha256"]
                            and last["reviewed_tree"] == pub["tree"] == report["head_tree"]
                            == p["candidate"]["source_tree"], "Cannot retry this premerge decision")
        return report

    def check_source(self, record):
        def verify():
            candidate = record["progress"]["candidate"]
            expected = {k: candidate[k] for k in ("source_tree", "index_tree")}
            if self.snapshot(record) != expected:
                raise AttemptError("Source or index changed since independent approval")
            for _ in self.review_files(candidate, record):
                pass

        self.bounded_operation("verify candidate evidence", verify)

    def prepare_reconciliation(self, record, evidence):
        """Pin Git's exact three-way result before changing any part of the checkout."""
        p = record["progress"]
        old, candidate, workspace = record["base"], p["candidate"], record["workspace"]
        master, tree = self.baseline()
        self.applicable_base(record["approved"], master, p["integrate"], record=record)
        self.authorized(record["approved"], master, record)
        self.check_source(record)
        merged, conflicts = publication.integration_tree(self, old, master, candidate["source_tree"])
        diff = ("diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--binary", "--full-index")
        def patch(before, after):
            return git(self.worker, workspace, *diff, before, after, "--")[1]
        stats = git(self.worker, workspace, "diff", "--numstat", "-z", "--no-renames", master, merged, "--")[1]
        changes = [row.split("\t", 2) for row in stats.decode().split("\0") if row]
        missing = ({row[2] for row in changes} | set(conflicts)) - set(workflow.scope(record)["paths"])
        if missing:
            p["integrate"] = master
            return sorted(missing)

        # Preserve both inputs. Apply only the delta against the verified unstaged
        # snapshot. Never reset a checkout, stage conflict markers or move master.
        n = len(p["turns"])
        name, delta = f"integration-{n}.patch", patch(old, master)
        atomic(evidence / name, delta)
        change = dict(attempt=record["id"], base=old, master=master, previous=candidate["source_tree"],
                      context=p["context"], candidate_sha256=sha(json_bytes(candidate)),
                      conflicts=conflicts, files={name: sha(delta), candidate["patch"]: candidate["patch_sha256"]})
        name, delta = f"candidate-{n}-integration.patch", patch(master, merged)
        atomic(evidence / name, delta)
        target = dict(attempt=record["id"], source_tree=merged, index_tree=tree, changed_files=changes,
                      qualification=[], passed=False, patch=name, patch_sha256=sha(delta))
        p.update(integrate=master, reconciling=dict(change=change, target=target))
        self.ledger.update(record, progress=p)

    def reconcile_candidate(self, record, evidence):
        """Resume only an exact prefix of apply, read-tree, compare-and-swap HEAD."""
        with self.workload("reconcile candidate integration", "git"):
            return self._reconcile_candidate(record, evidence)

    def _reconcile_candidate(self, record, evidence):
        p, pub = record["progress"], record["publication"]
        if "reconciling" not in p:
            missing = self.prepare_reconciliation(record, evidence)
            if missing:
                return missing
        else:
            self.applicable_base(record["approved"], self.baseline()[0], p["integrate"], record=record)
            self.authorized(record["approved"], p["integrate"], record)
            for _ in self.review_files(p["candidate"], record):
                pass
        change, target = p["reconciling"]["change"], p["reconciling"]["target"]
        old, master, workspace = record["base"], change["master"], record["workspace"]
        previous, merged = change["previous"], target["source_tree"]
        index, tree = record["base_tree"], target["index_tree"]
        if (p["integrate"] != master or old != change["base"] or change["context"] != p["context"]
                or change["candidate_sha256"] != sha(json_bytes(p["candidate"]))):
            raise AttemptError("Integration checkpoint changed")
        for _ in self.review_files(target, dict(record, progress=dict(p, reconciliations=[change]))):
            pass
        head = self.git(self.canonical, "rev-parse", "refs/heads/" + record["branch"])
        snapshot = self.snapshot(dict(record, base=head))
        source, staged = snapshot["source_tree"], snapshot["index_tree"]
        if (source, staged, head) not in ((previous, index, old), (merged, index, old),
                                          (merged, tree, old), (merged, tree, master)):
            raise AttemptError("Workspace, index or issue branch differs from integration checkpoint")
        if source != merged:
            update = git(self.worker, workspace, "diff", "--no-ext-diff", "--no-textconv", "--no-renames",
                         "--binary", "--full-index", previous, merged, "--")[1]
            git(self.worker, workspace, "apply", "--binary", "--whitespace=nowarn", "-", input_data=update)
        if staged != tree:
            self.git(workspace, "read-tree", master)
        if head != master:
            self.git(workspace, "update-ref", "HEAD", master, old)
        record.update(base=master, base_tree=tree)
        p.pop("comparison", None)
        p["candidate"] = target
        p.setdefault("reconciliations", []).append(change)
        p.pop("reconciling")
        if "head" in pub:
            pub["integrate_base"] = master

    def repair_conflict(self, record, master, api, pr):
        """A conflicting draft needs a new reviewed tree, not a rerun of its old head."""
        p, pub = record["progress"], record["publication"]
        if record["base"] == master or not p["finished"] or "target" in pub:
            return False
        if not publication.integration_tree(self, record["base"], master, p["candidate"]["source_tree"])[1]:
            return False
        self.authorized(record["approved"], master, record)
        self.publication_guard(record)
        if pr:
            publication.verify_pr(pr, self.target, record, pub["head"])
            publication.require(pr["state"] == "open" and not pr["merged"], "PR left the approved branch")
            publication.draft(api, pr, True)
            if record["status"] == workflow.READY:
                folder = self.evidence_dir(record)
                atomic(folder / f'review-{len(p["turns"])}.json', private_read(folder / "review.json", AUTHORITY_UID))
        kind = "hosted" if pr else "implementation"
        budget = (workflow.execution_policy(record)["hosted_corrections"] if pr else
                  self.workflow_config()["corrections"]["implementation"])
        status, reason = workflow.repair_candidate(p, kind, budget)
        publication.require(status == "running", reason)
        p["corrections"][kind] -= 1
        p["deferred_correction"] = kind
        pub.pop("ready_sha256", None)
        pub.pop("supplement", None)
        pub.pop("refresh", None)
        p.update(integrate=master, finished=False)
        self.publication_checkpoint(record, status="answered", progress=p, publication=pub, reason=None)
        return True

    def refresh_integration(self, record, api, pr, master, policy):
        """Withdraw a stale decision and trigger ci.yml on the same draft and head."""
        pub, grant, p = record["publication"], record["approved"], record["progress"]
        endpoint = f'/pulls/{pub["pr"]}'
        if "refresh" not in pub:
            publication.require(self.retry_limit(record) > 0 and record["implementation_left"] > 0,
                                "Integration refresh disabled or review time exhausted")
            publication.require(p["finished"] and not p["pending"], "Reconcile interrupted review before refresh")
            if record["status"] == workflow.READY:
                folder = self.evidence_dir(record)
                atomic(folder / f'review-{len(p["turns"])}.json', private_read(folder / "review.json", AUTHORITY_UID))
            pub.pop("ready_sha256", None)
            pub.pop("supplement", None)  # Its digest stays in the previous integration's hosted evidence.
            pub.update(refresh="draft", refresh_for=[pub["head"], pub["ci_base"]], submitted=time.time())
            self.publication_checkpoint(record, status=publication.CI, publication=pub)

        if pub["refresh"] in ("draft", "replace"):
            replacing = pub["refresh"] == "replace"
            publication.draft(api, pr, True)
            pr = api.get(endpoint)[0]
            publication.verify_pr(pr, self.target, record, pub["head"])
            publication.require(pr["state"] == "open" and pr["draft"] and not pr["merged"],
                                "Cannot reconcile draft before integration qualification")
            # The PR may still describe its last qualified integration until reopened.
            # Wait if only the PR advanced or it reports an unrelated base.
            if replacing:
                publication.require(master == pub["ci_base"] == pr["base"]["sha"] and pr.get("mergeable") is True
                                    and pr.get("merge_commit_sha") not in (None, pub.get("integration")),
                                    "Current test merge unavailable for replacement")
                publication.commit(api, pr["merge_commit_sha"], parents=[master, pub["head"]])
            elif master == pub["ci_base"] or pr["base"]["sha"] not in (master, pub["ci_base"], pub.get("qualified_base")):
                publication.require(time.time() - pub["submitted"] < 60 * policy["ci_timeout_minutes"],
                                    "PR base did not converge with master")
                return
            tip, _ = self.baseline()
            if tip != master:
                return
            self.applicable_base(grant, master, pub["ci_base"], record=record)
            self.authorized(grant, record["base"], record)
            publication.require(pr.get("mergeable") is not False, "Resolve the integration conflict with the owner")
            runs = publication.runs_for_head(api, pr, policy)
            if replacing:
                publication.require(runs and runs[0]["id"] == pub["replacement"] and runs[0]["status"] == "completed"
                                    and runs[0]["conclusion"] == "success", "Stale run changed or did not pass")
                try:
                    publication.hosted(api, GitHub(self.target, admission=self.workload)
                                       if getattr(self.github, "token", None) else self.github,
                                       pr, policy, stale_runs=pub["stale_runs"], previous=pub.get("integration"),
                                       refresh=(self, record))
                except publication.StaleIntegration as stale:
                    publication.require(stale.run == pub["replacement"], "Stale run changed")
                else:
                    raise AttemptError("No proof that Actions tested the previous integration")
            # A strict descendant gets one reservation of its own. Failed publication
            # retries remain charged separately, including those on older checkpoints.
            target = [pub["head"], master]
            publication.require(replacing or pub.get("refresh_for") != target, "Integration already reserved")
            stale = set(pub.get("stale_runs", []))
            if "ci_run" in pub:
                stale.add(pub["ci_run"])
            fresh = not replacing and runs and runs[0]["id"] not in stale and any(
                link["number"] == pub["pr"] and link["head"]["sha"] == pub["head"]
                and link["base"]["sha"] == master for link in runs[0]["pull_requests"])
            stale.update(run["id"] for run in (runs[1:] if fresh else runs))
            pub.update(ci_base=master, refresh_for=target, stale_runs=sorted(stale), refresh="waiting" if fresh else "close",
                       submitted=time.time())
            self.publication_checkpoint(record, publication=pub)

        # Checkpoint before each PATCH. A lost reply is reconciled from the observed
        # PR state, including a restart between close and reopen.
        for step, desired, following in (("close", "closed", "reopen"), ("reopen", "open", "waiting")):
            if pub["refresh"] != step:
                continue
            if pr["state"] != desired:
                self.publication_guard(record)
                self.authorized_issue(grant)
                publication.require(pr["draft"] and not pr["merged"], "PR left draft during CI refresh")
                if step == "close":
                    if master != api.get(f"/commits/{self.base_branch}")[0]["sha"]:
                        return  # Reassess the new tip before closing.
                    publication.require(pub["ci_base"] == master, "Master moved again before CI refresh")
                    if pr["base"]["sha"] not in (master, pub.get("qualified_base")):
                        publication.require(OID.fullmatch(pr["base"]["sha"]), "Missing PR base identity")
                        self.applicable_base(grant, master, pr["base"]["sha"], record=record)
                elif master != pub["ci_base"]:
                    # A stop after close can straddle another owner merge. The one
                    # outstanding reopen will already trigger CI on this newer tip.
                    if self.baseline()[0] != master:
                        return
                    self.applicable_base(grant, master, pub["ci_base"], record=record)
                    pub.update(ci_base=master, refresh_for=[pub["head"], master], submitted=time.time())
                    self.publication_checkpoint(record, publication=pub)
                pr = api.request("PATCH", endpoint, {"state": desired})[0]
                publication.verify_pr(pr, self.target, record, pub["head"])
                publication.require(pr["state"] == desired and not pr["merged"], "Unexpected PR transition")
            pub["refresh"] = following
            self.publication_checkpoint(record, publication=pub)
        publication.require(pr["state"] == "open" and pr["draft"], "Expected the same open draft after refresh")
        publication.require(pr.get("mergeable") is not False, "Resolve the integration conflict with the owner")
        publication.progress(api, pr, record, f'Fresh CI pending for {pub["head"]} against {pub["ci_base"]}.')
        # Keep the existing reservation while GitHub recalculates the test merge.
        # Never schedule a second close/reopen or review the old integration.
        if pr["base"]["sha"] != master or pr.get("merge_commit_sha") in (None, pub.get("integration")):
            publication.require(time.time() - pub["submitted"] < 60 * policy["ci_timeout_minutes"],
                                "PR integration did not converge after CI refresh")
            return
        pub.pop("refresh")
        self.publication_checkpoint(record, publication=pub)

    def publish_or_review(self, record, api):
        key, pub, p = str(record["issue"]), record["publication"], record["progress"]
        candidate = p["candidate"]
        self.publication_guard(record)
        api.verify()
        pr = api.get(f'/pulls/{pub["pr"]}')[0] if "pr" in pub else None
        if pr and pr["merged"]:
            publication.verify_pr(pr, self.target, record, pub["head"])
            if pub.get("readiness_invalidated"):
                self.record_invalidated_merge(record, pr)
                return
            publication.require(record["status"] == workflow.READY, "Owner merged before verified readiness")
            publication.require((pr.get("merged_by") or {}).get("login") == self.target["merge_owner"],
                                "Confirm the owner merge before releasing this slot")
            issue = self.github.issue(record["issue"])
            if issue["state"] == "closed" and issue.get("state_reason") == "completed":
                self.accept_reviewed(record["issue"], record, self.remote_tip())
            else:
                self.ledger.update(record, reason="Owner merge detected. Waiting for linked issue completion.")
            return

        policy = self.workflow_config()["publication"]
        if record["status"] == publication.PUBLISHING or publication.interrupted_update(record):
            self.check_source(record)
            digest = workflow.verify_draft(record, self.record_answers(record))
            if (record["approved"]["workflow"] == workflow.PUBLISH
                    and not p["corrections"]["hosted"] and digest != record["approved"]["candidate_sha256"]):
                raise AttemptError("Draft no longer matches publication authority")
            if not set(row[2] for row in candidate["changed_files"]) <= set(pub["paths"]):
                raise AttemptError("Hosted correction changed paths outside publication approval")
            base, _ = self.baseline()
            if record["approved"]["workflow"] == workflow.AUTONOMOUS:
                self.applicable_base(record["approved"], base, record=record)
                if self.repair_conflict(record, base, api, pr):
                    return
            elif self.bounded_operation("verify publication base ancestry", lambda: git(
                    self.worker, self.canonical, "merge-base", "--is-ancestor", record["base"], base, check=False)[0]):
                raise AttemptError("Approved base is no longer reachable from master")

            def authorize_ref():
                self.bounded_operation("verify publication authorization", lambda: self.authorized(
                    record["approved"], record["base"], record, master=base))
                self.check_source(record)
                if self.remote_tip() != base:
                    raise PublicationTipMoved()
                self.publication_guard(record)

            publication.publish(self, api, self.target, record, policy, authorize_ref)
            return

        publication.verify_pr(pr, self.target, record, pub["head"])
        checked = record["status"] in (workflow.CHECKED, workflow.READY)
        recovering = not p.get("finished")
        closed_for_ci = pr["state"] == "closed" and pub.get("refresh") in ("close", "reopen")
        publication.require((pr["state"] == "open" or closed_for_ci)
                            and (checked or pr["draft"] or pub.get("refresh") == "draft")
                            and (recovering or pub["tree"] == candidate["source_tree"]),
                            "PR closed or source/draft changed")
        publication.commit(api, pub["head"], pub["tree"], pub.get("parents", [pub["parent"]]))
        self.authorized_issue(record["approved"])
        master = api.get(f"/commits/{self.base_branch}")[0]["sha"]
        supplement = pub.get("supplement")
        if supplement and record["status"] != workflow.READY:
            publication.require(pub["ci_base"] == master == pr["base"]["sha"] and "refresh" not in pub,
                                "Master changed before evidence-only review")
        if p["pending"]:
            publication.require(pub["ci_base"] == master == pr["base"]["sha"] and "refresh" not in pub,
                                "Reconcile pending turn before integration drift")
        can_refresh = (record["approved"]["workflow"] == workflow.AUTONOMOUS
                       and record["approved"].get("reopen_for_ci") is True
                       and (not supplement or record["status"] == workflow.READY))
        completed_ci = pub.get("observed_ci")
        reviewed_base = (pub["ci_base"] if record["status"] == workflow.READY else
                         completed_ci.get("base") if isinstance(completed_ci, dict) else
                         completed_ci[3] if isinstance(completed_ci, list) and len(completed_ci) == 5 else None)
        if (checked and reviewed_base and pr["state"] == "open"
                and (master != reviewed_base or pr["base"]["sha"] != reviewed_base)):
            self.invalidate_readiness(record, "PR does not target current master",
                                      replacement=can_refresh, base_changed=True)
            with self.progressing(None):
                self.reconcile_draft(record, api)
            if not can_refresh or master == reviewed_base:
                return
            pub, checked = record["publication"], False
            pr = api.get(f'/pulls/{pub["pr"]}')[0]
            publication.verify_pr(pr, self.target, record, pub["head"])
        # A lagging fetch must still enter draft reconciliation immediately.
        if (can_refresh and pr["state"] == "open" and pub.get("refresh") in (None, "draft", "close", "waiting")
                and master != record["base"]
                and (pub["ci_base"] != master or pr.get("mergeable") is False)
                and self.baseline()[0] == master):
            self.applicable_base(record["approved"], master, pub["ci_base"], record=record)
            if self.repair_conflict(record, master, api, pr):
                return
            if pub["ci_base"] != master and pub.get("refresh") in ("close", "waiting"):
                pub["refresh"] = "draft"  # A newer tip superseded the unfinished refresh.
                self.ledger.update(record, publication=pub)
        if can_refresh and ("refresh" in pub or pub["ci_base"] != master or pr["base"]["sha"] != master):
            self.refresh_integration(record, api, pr, master, policy)
            return
        publication.require(pr["base"]["sha"] == master, "PR does not target current master")
        execution = {}
        reviewed = self.reviewed_execution(record) if checked else None
        report = publication.hosted(api, GitHub(self.target, admission=self.workload)
                                    if getattr(self.github, "token", None) else self.github,
                                    pr, policy, stale_runs=pub.get("stale_runs", ()),
                                    refresh=(self, record) if pub.get("refresh_for") == [pub["head"], master] else None,
                                    previous=pub.get("integration") if pub.get("qualified_base") != master else None,
                                    metadata_only=True, execution=execution, admit_completed=self.bounded_operation,
                                    reviewed=reviewed, replacement=pub.get("readiness_invalidated", {}).get("execution"),
                                    advance_replacement=lambda observed: self.advance_readiness_replacement(record, observed),
                                    invalidate=lambda reason, observed, **options: self.invalidate_readiness(
                                        record, reason, observed, **options))
        if record.get("draft_pending") or checked and report is None:
            return
        self.retire_superseded_hosted_wait(record, execution)

        def verify_discussion():
            return publication.discussion(api, pr, report, BOUNDED_LIST if self.worker.bounded else EVIDENCE_LIMIT)

        if checked:
            publication.require(report and report["conclusion"] == "success",
                                "Head, master integration, required checks or review evidence changed")
            if reviewed.get("verification") != execution["verified"]["verification"] and reviewed.get("verification"):
                self.invalidate_readiness(record, "Hosted evidence identity changed after independent review", execution)
                return
            retained_report = self.hosted_record(record)
            observation = {key: value for key, value in retained_report.items() if key in report}
            publication.require(observation == report,
                                "Head, master integration, required checks or review evidence changed")
        if report:
            report.update(head_tree=pub["tree"], approved_base=record["base"], issue=record["issue"],
                          state=pr["state"], auto_merge=pr.get("auto_merge"), target=pr["base"]["ref"])
            if checked or recovering:
                self.bounded_operation("verify hosted discussion", verify_discussion)
                # The report hash binds these downloads to this exact set of job and artifact IDs.
                report["evidence"] = self.hosted_record(record)["evidence"]
        if checked:
            self.check_source(record)
            last = self.record_answers(record)[-1]
            publication.require(report and report["conclusion"] == "success"
                                and sha(private_read(self.evidence_dir(record) / p["hosted_file"], AUTHORITY_UID))
                                == p["hosted_sha256"]
                                and sha(json_bytes(report)) == p["hosted_sha256"] == last["hosted_sha256"]
                                and last["verdict"] == "MERGE-READY" and last["reviewed_tree"] == pub["tree"],
                                "Head, master integration, required checks or review evidence changed")
            if record["status"] == workflow.READY:
                publication.require(not pr["draft"], "PR returned to draft. Owner review required.")
                return
            self.authorized(record["approved"], record["base"], record)
            self.check_source(record)
            self.publication_guard(record)
            invalidated = pub.get("readiness_invalidated")
            if invalidated and invalidated["review"]:
                def archive_review():
                    folder = self.evidence_dir(record)
                    archive = folder / f'review-{invalidated["turns"]}.json'
                    if not archive.exists():
                        atomic(archive, self.bounded_evidence_read(folder / "review.json", AUTHORITY_UID))

                self.bounded_operation("archive invalidated review", archive_review)
            with self.workload("verify PR readiness transition", "metadata"):
                publication.draft(api, pr, False)
                current = api.get(f'/pulls/{pub["pr"]}')[0]
                publication.verify_pr(current, self.target, record, pub["head"])
                if not (can_refresh and current["base"]["sha"] != master):
                    publication.require(not current["draft"] and current["base"]["sha"] == master
                                        and current.get("merge_commit_sha") and current.get("mergeable") is not False,
                                        "Draft transition changed source or integration")
                    if current["merge_commit_sha"] != report["integration"]:
                        publication.commit(api, current["merge_commit_sha"], report["integration_tree"],
                                           [master, pub["head"]])
                    pub.pop("readiness_invalidated", None)
                    pub.update(qualified_base=master, ci_base=master, integration=report["integration"],
                               merge_tree=report["integration_tree"], ready_sha256=p["hosted_sha256"],
                               ready_execution=dict(execution["verified"], test_merge=current["merge_commit_sha"],
                                                    **publication.readiness_identities(report)))
                    packet = dict(publication=pub, progress=p, approved=record["approved"],
                                  authorization_revision=record["authorization_revision"])
                    if "premerge_configuration" in record:
                        packet["premerge_configuration"] = record["premerge_configuration"]
                    atomic(self.evidence_dir(record) / "review.json", json_bytes(packet))
                    self.publication_checkpoint(record, status=workflow.READY, publication=pub, reason=None)
            if record["status"] != workflow.READY:
                self.refresh_integration(record, api, current, api.get(f"/commits/{self.base_branch}")[0]["sha"], policy)
                return
            try:
                publication.progress(api, current, record, f'CI and independent premerge review passed for {pub["head"]} '
                                     f'against {master}. Awaiting owner merge. [CI]({report["run_url"]})')
            except ResourceWait:
                pass  # The verified readiness checkpoint already has the source and CI binding.
            return
        if supplement and not recovering:
            if report:
                self.bounded_operation("verify hosted discussion", verify_discussion)
            previous = self.premerge_checkpoint(record)
            retained = previous["evidence"]
            publication.require(report and report["conclusion"] == "success" and p["hosted_sha256"] == supplement
                                and sha(json_bytes(dict(report, evidence=retained))) == supplement
                                and pr["merge_commit_sha"] == retained.get("equivalent_merge_at_review", report["integration"]),
                                "Source, integration, checks or review state changed since the pending review")
        if report is None:
            # Only a current verified report can park after the CI deadline.
            # A prior completion never exempts a rerun or incomplete verification.
            detail = ("current execution pending" if execution.get("status") in ("queued", "in_progress", "waiting",
                                                                              "requested", "pending")
                      else "current execution evidence incomplete")
            publication.require(time.time() - pub["submitted"] < 60 * policy["ci_timeout_minutes"],
                                f"CI not complete for this head and master. Inspect required checks ({detail}).")
            return
        passed = report["conclusion"] == "success"
        observed_run = execution["verified"]
        if not recovering and pub.get("observed_ci") != observed_run:
            pub["observed_ci"] = observed_run
            self.publication_checkpoint(record, publication=pub)
        self.check_parked_operation(record)
        self.check_source(record)
        issue, dependencies = self.bounded_operation("verify hosted review authority", lambda: self.authorized(
            record["approved"], record["base"], record, master=master))
        evidence = self.evidence_dir(record)
        if recovering:
            publication.require((not p["pending"] or record.get("inference"))
                                and p["hosted_sha256"] == sha(json_bytes(report))
                                and private_read(evidence / p["hosted_file"], AUTHORITY_UID) == json_bytes(report),
                                "Cannot resume against changed hosted evidence")
        else:
            with self.workload("prepare hosted evidence", "git"):
                if "discussion" not in report:
                    publication.discussion(api, pr, report)
                prefix = f'hosted-{len(p["turns"])+1}'
                name = prefix + ".json"
                def save(filename, data):
                    path = evidence / f"{prefix}-{filename}"
                    atomic(path, data)
                    return path.name
                if supplement:
                    report["evidence"] = dict(retained, supplements=supplement, files=dict(retained["files"]))
                else:
                    previous = None
                    if "recheck" in pub and pub["recheck"] == p["hosted_sha256"]:
                        previous = self.premerge_checkpoint(record)
                        publication.require(passed, "Fresh successful qualification required before premerge retry")
                        if previous["conclusion"] == "failure" or previous.get("evidence", {}).get("files"):
                            publication.require(report["run"] != previous["run"] or report["attempt"] > previous["attempt"],
                                                "No new qualification attempt to review")
                    report["evidence"] = publication.review_evidence(api, report, save, previous)
                if report["integration"] != pr["merge_commit_sha"]:
                    report["evidence"]["equivalent_merge_at_review"] = pr["merge_commit_sha"]
                if passed or report["approved_base"] != report["base"]:
                    publication.integration_evidence(self, api, report, pr["merge_commit_sha"], candidate, save)
                atomic(evidence / name, json_bytes(report))
                p.update(stage="premerge", role="reviewer", finished=False, hosted_sha256=sha(json_bytes(report)),
                         hosted_passed=passed, hosted_file=name)
        pub["ci_run"] = report["run"]
        self.publication_checkpoint(record, progress=p, publication=pub, status=publication.CI, resume_hosted=True)
        self.check_parked_operation(record)
        message = "Independent premerge review" if passed else "Investigating failed checks"
        publication.progress(api, pr, record, f'{message} for {pub["head"]}. [CI]({report["run_url"]})')
        self.run_workflow(record, issue, dependencies, evidence, True, report)
        with self.ledger.transaction() as state:
            latest = state["attempts"][key][-1]
        with self.progressing(latest):
            if latest["status"] in (workflow.CHECKED, publication.PUBLISHING):
                self.publish_or_review(latest, api)
            elif latest["status"] != "plan-approved":
                publication.progress(api, pr, latest, f'Blocked. {latest["reason"]} Inspect HS5 attempt {latest["id"]} '
                                     f'and [the qualification run]({report["run_url"]}).')

    def reconcile_draft(self, record, api):
        pub = record["publication"]
        with self.workload("withdraw invalidated PR readiness", "metadata"):
            pr = api.get(f'/pulls/{pub["pr"]}')[0]
            publication.require(pr["number"] == pub["pr"] and pr["node_id"] == pub["node"],
                                "Cannot withdraw readiness from a different PR")
            if pr.get("merged") and pub.get("readiness_invalidated"):
                self.record_invalidated_merge(record, pr)
                return
            if pr["state"] == "open":
                publication.draft(api, pr, True)
                publication.progress(api, pr, record, "Blocked. Verify the approved head, master and CI "
                                     f'for #{record["issue"]}. Inspect hs5 status, attempt {record["id"]}.')
        with self.progressing(record):
            self.resource_resumed("withdraw invalidated PR readiness", "metadata")
            self.resource_resumed("read or update GitHub metadata", "metadata")
        self.ledger.update(record, draft_pending=False)

    def poll_publication(self, record):
        api = None
        try:
            if record.get("draft_pending"):
                # Retry only withdrawal. It remains applicable if the grant was withdrawn.
                self.reconcile_draft(record, self.publisher())
                return
            api = self.publisher()
            with self.progressing(record):
                if publication.invalidated_closeout(record):
                    pub = record["publication"]
                    with self.workload("observe invalidated owner merge", "metadata"):
                        pr = api.get(f'/pulls/{pub["pr"]}')[0]
                        try:
                            publication.verify_pr(pr, self.target, record, pub["head"])
                        except AttemptError:
                            disposition = "identity-changed"
                        else:
                            disposition = "closed" if pr["state"] == "closed" else None
                    if disposition != "identity-changed" and pr["merged"]:
                        self.record_invalidated_merge(record, pr)
                    elif disposition:
                        pub["readiness_invalidated"]["disposition"] = disposition
                        self.ledger.update(record, publication=pub, resume_status=None)
                    return
                self.publish_or_review(record, api)
                self.resource_resumed("read or update GitHub metadata", "metadata")
            if record.get("draft_pending"):
                self.reconcile_draft(record, api)
        except PublicationTipMoved:
            return False
        except ResourceWait as error:
            self.defer(record, error, publication_path=True)
            return False
        except (AttemptError, OSError, KeyError, TypeError, ValueError) as error:
            if not isinstance(error, AttemptError):
                error = AttemptError(f"Publication evidence error ({type(error).__name__})")
            if record.get("draft_pending") or publication.invalidated_closeout(record):
                raise error  # Keep the protected withdrawal checkpoint and its original disposition.
            with self.ledger.transaction() as state:
                latest = state["attempts"][str(record["issue"])][-1]
            # A temporary outage leaves the last checkpoint pollable after backoff.
            if error.retry_at and (publication.interrupted_update(latest) or latest["status"] in (
                    publication.CI, publication.PUBLISHING, workflow.CHECKED, workflow.READY)):
                raise error
            # An unconfirmed publication target has never earned readiness.
            # Do not mutate a draft that failed the identity check.
            pub = latest["publication"]
            self.record_error(latest, error, draft_pending="pr" in pub and "target" not in pub)
            if api and latest.get("draft_pending"):
                try:
                    self.reconcile_draft(latest, api)
                except ResourceWait as wait:
                    self.defer(latest, wait, publication_path=True)
            if error.systemic:
                raise error

    def remote_tip(self):
        self.github.verify()
        tip = self.github.get(f"/commits/{self.base_branch}")[0].get("sha", "")
        if not OID.fullmatch(tip):
            raise AttemptError("Invalid default branch identity", systemic=True)
        return tip

    def acceptance_ancestry(self, merge, base):
        if merge == base:
            return True
        local = self.bounded_operation("verify merged ancestry", lambda: git(
            self.worker, self.canonical, "merge-base", "--is-ancestor", merge, base, check=False)[0])
        if local in (0, 1):
            return not local
        try:
            compare, _ = self.github.get(f"/compare/{merge}...{base}?per_page=1")
        except AttemptError as error:
            if str(error).endswith("HTTP 404"):
                return False
            raise
        return (compare.get("status") in ("ahead", "identical")
                and (compare.get("merge_base_commit") or {}).get("sha") == merge
                and (compare.get("base_commit") or {}).get("sha") == merge)

    def accept_reviewed(self, number, record, base):
        if pub := record.get("publication"):
            publication.require(record["status"] == workflow.READY and not record.get("draft_pending")
                                and not pub.get("readiness_invalidated"), "Owner merge requires current verified readiness")
        for event in self.github.pages(f"/issues/{number}/timeline"):
            pull = self.linked_pull(number, event)
            if pull is None:
                continue
            merged = self.merged_pr(pull)
            if merged is None:
                continue
            merge, head = merged
            if not self.acceptance_ancestry(merge, base):
                continue
            if "publication" in record:
                pub = record["publication"]
                if pull != pub["pr"]:
                    continue
                publication.require(head == pub["head"] and self.commit_tree(head) == pub["tree"]
                                    and self.commit_tree(merge) == pub["merge_tree"],
                                    "Owner merge differs from qualified head or tested integration")
            elif self.commit_tree(head) != record["source"]["source_tree"]:
                continue
            issue = self.github.issue(number)
            if issue.get("state") != "closed" or issue.get("state_reason") != "completed":
                return
            binding = None
            if record["approved"].get("workflow"):
                binding = WORKFLOW.resolve()
                if self.workflow_config()["revision"] != workflow.binding(record):
                    return
            self.health()
            self.require_idle()
            if self.remote_tip() != base:
                return
            if self.ledger.finish_review(record, expected=record["status"], accepting=True, binding=binding,
                                         status="accepted", accepted_pr=pull, integration_commit=merge):
                self.resource_resumed("read or update GitHub metadata", "metadata")
            return

    def dispose_review(self, number, reason, pull):
        reason = (reason or "").strip()
        if not reason or len(reason) > 500 or not reason.isprintable():
            raise AttemptError("Disposition requires a nonempty single-line reason of at most 500 characters")
        with self.ledger.transaction() as state:
            history = state["attempts"].get(str(number))
            if not history or history[-1]["status"] != "review-ready":
                raise AttemptError("Only a review-ready candidate can be disposed")
            record = history[-1]
        disposition = {"reason": reason}
        status = "rejected"
        if pull is not None:
            self.github.verify()
            issue = self.github.issue(number)
            if (issue.get("state") != "closed" or issue.get("state_reason") != "completed"
                    or not any(self.linked_pull(number, event) == pull for event in
                               self.github.pages(f"/issues/{number}/timeline"))):
                raise AttemptError("Superseding PR must be linked to the completed issue")
            merged = self.merged_pr(pull)
            if merged is None:
                raise AttemptError("Superseding PR must be merged into the default branch")
            merge, head = merged
            master, _ = self.github.get(f"/commits/{self.base_branch}")
            tip = master.get("sha") or ""
            if not OID.fullmatch(tip):
                raise AttemptError("Invalid default branch identity", systemic=True)
            comparison, _ = self.github.get(f"/compare/{merge}...{tip}?per_page=1")
            if (comparison.get("status") not in ("ahead", "identical")
                    or (comparison.get("merge_base_commit") or {}).get("sha") != merge):
                raise AttemptError("Superseding merge is not an ancestor of current master")
            tree = self.commit_tree(head)
            if tree == record["source"]["source_tree"]:
                raise AttemptError("The merged PR has the original qualified tree and can be accepted automatically")
            status = "superseded"
            disposition["superseding"] = {"pr": pull, "head_commit": head, "head_tree": tree,
                                          "integration_commit": merge, "verified_master": tip}
        disposition["at"] = time.time()
        if not self.ledger.finish_review(record, status=status, review_disposition=disposition):
            raise AttemptError("Candidate review state changed during disposition")

    def issue_notice(self, record):
        """Only fixed status text leaves the ledger. PR updates take over after publication."""
        if (record["approved"].get("workflow") != workflow.AUTONOMOUS
                or not getattr(self.github, "token", None) or record.get("publication", {}).get("pr")):
            return
        issue = record["issue"]
        p = record["progress"]
        category = record["status"]
        if record["status"] == "creating":
            message = f'WorkflowV2 started at {record["base"]}. Independent review precedes draft publication.'
        elif record["status"] == "plan-approved" and (record.get("reason") or "").startswith("Waiting for prerequisite"):
            category, message = "prerequisite", "WorkflowV2 is waiting for prerequisite integration."
        elif record["status"] == "answered" and "pending_evidence" in p:
            category, message = "evidence", "WorkflowV2 is collecting dispatcher evidence and will resume automatically."
        elif record["status"] in RETRIABLE:
            if (record.get("reason") or "").startswith(f'{p["stage"]} needs an owner decision'):
                category, message = "owner", f'WorkflowV2 needs an owner decision. Run `holy inspect {issue}`.'
            else:
                message = f'WorkflowV2 stopped during {p["stage"]}. Run `holy inspect {issue}` for its disposition.'
        else:
            return
        try:
            marker = f"<!-- holy-status:{record['id']}:{category} -->"
            if category in record.get("notice_categories", []):
                return
            self.publication_guard(record)
            self.authorized_issue(record["approved"])
            if not any(marker in (comment.get("body") or "") for comment in
                       islice(self.github.pages(f"/issues/{issue}/comments"), 100)):
                self.github.request("POST", f"/issues/{issue}/comments",
                                    {"body": f"{publication.marker(record)} {marker} {message}"})
            self.ledger.update(record, notice_categories=[*record.get("notice_categories", []), category])
        except ResourceWait:
            return  # Optional progress messages cannot interrupt a workflow handoff.
        except AttemptError as error:
            self.ledger.update(record, notice_error=str(error))

    def poll(self):
        with self.ledger.transaction() as state:
            if (state["paused"] or state["manual"] or state["hold"]
                    or state.get("backoff_until", 0) > time.time()):
                return
            histories = state["attempts"]
            approvals = state["approvals"]
        self.health()
        self.require_idle()
        try:
            self.reconcile_startup_claims()
            self.poll_records(state, histories, approvals)
        except ResourceWait as error:
            with self.ledger.transaction(write=True) as current:
                if current.get("coordination_wait") != error.details:
                    current["coordination_wait"] = error.details
        else:
            if state.get("coordination_wait"):
                with self.ledger.transaction(write=True) as current:
                    current.pop("coordination_wait", None)

    def poll_records(self, state, histories, approvals):
        if self.scope and any(a.get("workflow") == workflow.AUTONOMOUS and
                              (not histories.get(k) or histories[k][-1]["status"] != "accepted")
                              for k, a in approvals.items()):
            # Use coordinator quota for concurrent GitHub reads. Checks remain public.
            if not getattr(self.github, "token", None):
                self.github = self.publisher()
        for history in histories.values():
            record = history[-1]
            if (record.get("legacy_history_pending") and record.get("slot", 0) == self.slot
                    and approvals.get(str(record["issue"])) == record["approved"]):
                self.recover_legacy_history(record)
        pending = [history[-1] for history in histories.values()
                   if not self.slot and history[-1]["status"] == "review-ready"]
        ready_to_check = []
        for candidate in pending:
            with self.workload("observe linked issue completion", "metadata"):
                issue = self.github.issue(candidate["issue"])
            if issue.get("state") == "closed" and issue.get("state_reason") == "completed":
                ready_to_check.append(candidate)
        for candidate in ready_to_check:
            try:
                with self.progressing(candidate):
                    self.accept_reviewed(candidate["issue"], candidate, self.remote_tip())
            except ResourceWait as error:
                self.defer(candidate, error)
        for history in histories.values():
            record = history[-1]
            if record.get("slot", 0) != self.slot:
                continue
            if (record["status"] == publication.CI and record.get("retry_at", 0) > time.time()
                    and not record.get("draft_pending")):
                continue
            wait = resource_wait_view(state, str(record["issue"]))
            if wait and not wait.get("recovery_at") and wait["next_at"] > time.time():
                continue
            if (record.get("draft_pending") or publication.interrupted_update(record)
                    or publication.invalidated_closeout(record) or record["status"] in (
                        publication.PUBLISHING, publication.CI, workflow.CHECKED, workflow.READY)):
                self.poll_publication(record)
                self.health()
                self.require_idle()
            elif (record["status"] == "plan-approved" and record.get("dependency_poll_at", 0) <= time.time()
                  and (not (wait := resource_wait_view(state, str(record["issue"])))
                       or wait.get("recovery_at") or wait["next_at"] <= time.time())
                  and record["approved"].get("scope_from_plan")
                  and approvals.get(str(record["issue"])) == record["approved"]):
                with self.progressing(record):
                    result = self.run_attempt(record, False, None)
                    if result is not False:
                        self.resource_resumed("read or update GitHub metadata", "metadata")
                with self.ledger.transaction() as state:
                    latest = state["attempts"][str(record["issue"])][-1]
                self.issue_notice(latest)
                # A parked plan may depend on work still queued for this worker.
                if result is not False and record["status"] != "plan-approved":
                    return
        with self.ledger.transaction() as state:
            histories, approvals = state["attempts"], state["approvals"]
        # A read-only plan never adds a candidate to the implementation backlog.
        full = sum(occupies(h[-1]) for h in histories.values()) >= self.config["backlog"]

        def selectable(key):
            latest = grant_attempt(histories.get(key), approvals[key])
            wait = resource_wait_view(state, key, self.slot)
            if wait and not wait.get("recovery_at") and wait["next_at"] > time.time():
                return False
            if self.slot and approvals[key].get("workflow") != workflow.AUTONOMOUS:
                return False
            if latest and latest.get("slot", 0) != self.slot:
                return False
            if approvals[key].get("workflow") == workflow.PUBLISH:
                return False
            continuing = approvals[key].get("workflow") == workflow.CONTINUE
            if not latest:
                return not continuing
            return ((latest["status"] == "answered" and latest.get("retry_at", 0) <= time.time())
                    or (continuing and latest["status"] == "plan-approved") or
                    (latest.get("retry_requested") and latest["status"] in RETRIABLE))

        available = {int(key) for key in approvals if selectable(key)
                     and (not full or approvals[key].get("workflow") == workflow.MODE
                          or approvals[key].get("scope_from_plan")
                          or (histories.get(key) and (histories[key][-1].get("retry_requested")
                                                      or histories[key][-1]["status"] == "answered")))}
        if not available:
            return
        try:
            with self.workload("discover ready issues", "metadata"):
                picks = sorted({item["number"] for item in self.github.pages(
                    f"/issues?state=open&labels={LABEL}") if "pull_request" not in item} & available)
        except ResourceWait as error:
            self.queue_resource_wait(error, ((number, approvals[str(number)]) for number in available), histories)
            return
        queue = {str(n): "discovered" if n in picks else "Waiting for open issue and ready label"
                 for n in available}
        if not picks:
            with self.ledger.transaction(write=True) as state:
                state["queue"].update(queue)
            return
        try:
            base, tree = self.baseline()
        except ResourceWait as error:
            self.queue_resource_wait(error, ((number, approvals[str(number)]) for number in picks), histories)
            return
        for number in picks:
            key = str(number)
            previous = grant_attempt(histories.get(key), approvals[key])
            answered = bool(previous and previous["status"] == "answered")
            retry = answered or bool(previous and previous.get("retry_requested") and previous["status"] in RETRIABLE)
            approved = approvals[key]
            retrying_writer = retry and approved.get("scope_from_plan") and occupies(previous)
            scope = workflow.scope(previous) if retrying_writer else None
            wait = admission_wait(histories, approved, self.slot, self.config["backlog"], scope)
            if wait:
                queue[key] = wait
                continue
            automatic = approved.get("workflow") == workflow.AUTONOMOUS
            continuing = approved.get("workflow") == workflow.CONTINUE
            start_plan = continuing and not retry
            if retry and previous["approved"] != approved:
                queue[key] = "Retry requires the original approved revision and qualification plan"
                continue
            issue_base, issue_tree = (previous["base"], previous["base_tree"]) if previous else (base, tree)
            planning = approved.get("workflow") == workflow.MODE
            try:
                if answered:
                    with self.progressing(previous):
                        self.check_parked_operation(previous)
                if previous and not automatic and self.bounded_operation("verify retained base ancestry", lambda: git(
                        self.worker, self.canonical, "merge-base", "--is-ancestor", issue_base, base, check=False)[0]):
                    raise AttemptError("Retained base is no longer reachable from the default branch", "awaiting")
                if continuing:
                    plan = next((h for h in histories[key] if h["id"] == approved["plan_attempt"]), None)
                    if not plan or self.bounded_operation("verify continued plan base", lambda: self.git(
                            self.canonical, "rev-parse", f"{issue_base}^{{tree}}")) != issue_tree:
                        raise AttemptError("Missing approved plan or base tree")
                    workflow.verify_plan(plan, approved, self.record_answers(plan))
                if automatic:
                    issue_base, issue_tree = self.applicable_base(approved, base, record=previous)
                    if previous and (issue_base, issue_tree) != (previous["base"], previous["base_tree"]):
                        raise AttemptError("Retained attempt differs from the approved base")
                if planning or continuing or automatic:
                    config = self.workflow_config()
                    if config["revision"] != (workflow.binding(previous) if retry else approved["configuration"]):
                        raise AttemptError("WorkflowV2 configuration changed. Review before admission.")
                read_only = planning or (approved.get("scope_from_plan") and not retrying_writer)
                authorization = self.bounded_operation("verify work authorization", lambda: self.authorized(
                    approved, issue_base, previous if retry and not read_only else None, master=base))
                duration = (previous["implementation_left"] + previous["qualification_left"] if retry
                            else self.config["implementation_seconds"] + self.config["qualification_seconds"])
                # Only reserve monitoring that can fall in the current one-hour quota window.
                interval = max(60, self.config["poll_seconds"])
                window = self.github.reset - time.time()
                active_checks = 1 + int(min(duration, window if window > 0 else 3600) // interval)
                checks = 12 + 6 * len(authorization[1])
                if planning:
                    # Three full checks (intake, plan, final) plus issue reads for other turns.
                    checks = 3 * (4 + 3 * len(approved["prerequisites"])) + 2 + 2 * sum(
                        config["corrections"][stage] for stage in ("intake", "plan"))
                if continuing:
                    # Initial and final authorization, remaining turns and pre-qualification reads.
                    limits = config["corrections"]
                    checks = (12 + 6 * len(approved["prerequisites"]) +
                              3 * limits["implementation"] + 5 * limits["architecture"])
                self.github.reserve(checks + active_checks)
                if not answered:
                    operation = "intake writer" if planning or automatic else "implementation workspace"
                    with self.workload(operation, "agent", check_only=True):
                        pass
            except ResourceWait as error:
                self.queue_resource_wait(error, [(number, approved)], histories)
                continue
            except AttemptError as error:
                if error.systemic:
                    raise
                queue[key] = str(error)
                continue
            queue[key] = "eligible"
            self.health()
            self.require_idle()
            recovered_notice = False
            with self.ledger.transaction(write=True) as state:
                state["queue"].update(queue)
                if (state["paused"] or state["manual"] or state["hold"]
                        or state.get("backoff_until", 0) > time.time()
                        or state["approvals"].get(key) != approved or STOP):
                    return
                if any(h[-1]["status"] in ACTIVE and h[-1].get("slot", 0) == self.slot
                       for h in state["attempts"].values()):
                    raise AttemptError("Unreconciled execution record", systemic=True)
                wait = admission_wait(state["attempts"], approved, self.slot, self.config["backlog"], scope)
                if wait:
                    queue[key] = wait
                    continue
                history = state["attempts"].setdefault(key, [])
                if history != histories.get(key, []):
                    continue
                if retry and not answered and not history[-1].pop("retry_requested", False):
                    return
                branch = previous["branch"] if retry else f"feat/{number}-{approved['slug']}"
                workspace = previous["workspace"] if retry else str(self.workspace / f"issue-{number}")
                if start_plan and (branch != previous["branch"] or workspace != previous["workspace"]):
                    queue[key] = "Planned branch or workspace changed"
                    return
                if not retry and os.path.lexists(workspace):
                    state["queue"][key] = "Unregistered issue workspace exists"
                    return
                record = history[-1] if answered else {
                    "issue": number, "id": f"{number}-{len(history)+1}-{secrets.token_hex(4)}",
                    "number": len(history)+1, "status": "creating",
                    "slot": self.slot,
                    "base": issue_base, "base_tree": issue_tree, "approved": approved, "branch": branch,
                    "workspace": workspace, "thread": previous["thread"] if previous else None,
                    "started": time.time(), "qualification": [],
                    "implementation_left": previous["implementation_left"] if retry else self.config["implementation_seconds"],
                    "qualification_left": previous["qualification_left"] if retry else self.config["qualification_seconds"],
                }
                resource = state.get("resource_waits", {}).get(key)
                expected_grant = sha(json_bytes(approved))
                expected_wait = previous["id"] if previous else expected_grant
                if resource and (resource["identity"] != expected_wait
                                 or resource.get("grant_identity", expected_grant) != expected_grant):
                    self.retire_resource_wait(state, key, time.time())
                    resource = None
                if not previous:
                    waits = state.get("resource_waits", {})
                    for worker in (0, 1):
                        local_key = f"{key}/{worker}"
                        if local := waits.get(local_key):
                            matches = local["identity"] == expected_grant
                            if (worker == self.slot and matches
                                    and local["operation"] in ("intake writer", "implementation workspace")):
                                if resource:
                                    self.retire_resource_wait(state, key, time.time())
                                resource = waits[key] = waits.pop(local_key)
                            else:
                                recovered_notice |= matches and bool(local.get("prolonged_at"))
                                self.retire_resource_wait(state, local_key, time.time())
                if resource and not resource.get("recovery_at"):
                    if resource["operation"] in ("discover ready issues", "fetch default branch",
                                                 "verify default branch", "verify work authorization",
                                                 "verify base ancestry"):
                        resource["recovery_at"] = time.time()
                        recovered_notice |= bool(resource.get("prolonged_at"))
                    if resource["operation"] in ("intake writer", "implementation workspace") and recovered_notice:
                        resource.setdefault("prolonged_at", time.time())
                        recovered_notice = False
                    if not previous and resource["identity"] == sha(json_bytes(approved)):
                        resource["identity"] = record["id"]
                    if answered and resource["identity"] == record["id"]:
                        record["resuming_resources"] = True
                if answered:
                    # Keep a resource checkpoint pollable until the first phase
                    # actually starts. A crash here leaves no in-flight operation.
                    if not record.get("resuming_resources"):
                        record["status"] = "creating"
                    record.update(reason=None, retry_at=0)
                    record.pop("ended", None)
                elif planning or continuing or automatic:
                    progress = deepcopy(previous["progress"]) if previous else workflow.initial()
                    if previous and any("evidence_input" in turn for turn in progress["turns"]):
                        record["inference"] = deepcopy(previous.get("inference", []))
                    if start_plan:
                        progress.update(stage="implementation", role="implementation", finished=False)
                        progress["corrections"].update(implementation=0, architecture=0)
                    if continuing:
                        record["plan_approval"] = plan["approved"]
                    record.update(progress=progress, reviewer_thread=previous["reviewer_thread"] if previous else None,
                                  authorization_revision=sha(json_bytes(approved)))
                    if retrying_writer:
                        record["dependencies"] = previous["dependencies"]
                if not answered:
                    if not retry and (not approved.get("workflow") or start_plan):
                        record["workspace_pending"] = True
                    history.append(record)
            if recovered_notice:
                print(f"Issue #{key} resumed after a resource wait.", flush=True)
            if not answered:
                self.issue_notice(record)
            elif "pending_evidence" in record.get("progress", {}):
                self.issue_notice(dict(record, status="answered"))
            try:
                with self.progressing(record):
                    result = self.run_attempt(record, retry, authorization)
                    if result is not False:
                        self.resource_resumed("read or update GitHub metadata", "metadata")
            finally:
                if automatic:
                    with self.ledger.transaction() as state:
                        latest = state["attempts"][key][-1]
                    self.issue_notice(latest)
            if result is False or (automatic and latest["status"] == "answered"
                                   and (latest.get("reason") or "").startswith("Qualification runner busy")):
                continue  # Let another eligible issue use this worker during the shared runner's busy period.
            return
        with self.ledger.transaction(write=True) as state:
            state["queue"].update(queue)

    def recover(self):
        if self.members() or self.other_work():
            raise AttemptError("Previous workload remains in the supervised cgroup", systemic=True)
        with self.ledger.transaction() as state:
            records = [history[-1] for history in state["attempts"].values()
                       if history[-1]["status"] in ACTIVE and history[-1].get("slot", 0) == self.slot]
        for record in records:
            if "progress" in record:
                reason = ("Uncertain WorkflowV2 turn. Inspect the saved response and session before intervention."
                          if record["progress"]["pending"] else
                          "Interrupted between WorkflowV2 turns. Retry resumes the saved checkpoint.")
                self.record_error(record, AttemptError(reason, "interrupted"), recovering=True)
                continue
            reason = "Service interrupted. Inspect retained workspace and exact thread before retry."
            if not record["thread"]:
                reason = "Interrupted before durable thread capture. Inspect workspace and saved sessions."
            self.record_error(record, AttemptError(reason, "interrupted"), recovering=True)
            if record["status"] == "interrupted" and record["thread"]:
                self.ledger.update(record, legacy_history_pending=True)

    def recover_legacy_history(self, record):
        try:
            with self.progressing(record), self.workload("inspect legacy native history", "agent"):
                self.authorized_issue(record["approved"])
                self.verify_workspace(record)
                self.launchers()
                server = self.app(Path(record["workspace"]), time.monotonic() + 20, lambda: None, lambda _: None)
                try:
                    server.open(record["thread"], lambda _: None)
                finally:
                    server.close()
        except ResourceWait as error:
            self.defer(record, error)
            return
        except (AttemptError, OSError, ValueError, KeyError):
            self.ledger.update(record, legacy_history_pending=False,
                               reason="Workspace, GitHub or Codex reconciliation needs operator attention.")
        else:
            self.ledger.update(record, legacy_history_pending=False,
                               reason="Service interrupted. Inspect retained workspace and exact thread before retry.")

    def check_clippy_environment(self, *, cwd=None, runner=None, **options):
        # Check executable lookup before spending a correction turn. --version
        # on cargo-clippy alone returns before it tries to find clippy-driver.
        cwd = cwd or QUALIFICATION / "work"
        runner = runner or self.worker
        sandbox = self.qualification_sandbox(cwd)
        _, output = runner.run([*sandbox, "/usr/bin/readlink", "/proc/self/exe"], cwd, **options)
        if output.splitlines()[-1:] != [b"/usr/bin/readlink"]:
            raise AttemptError("Qualification sandbox cannot resolve /proc/self/exe")
        runner.run([*sandbox, RUST / "clippy-driver", "--version"], cwd, **options)
        print("Qualification sandbox resolved /proc/self/exe and started clippy-driver", flush=True)

    def run(self):
        self.scope = self.in_slice()
        if self.scope.name not in (UNIT, PEER) or self.members():
            raise AttemptError("Dispatcher is not the sole process in its systemd unit", systemic=True)
        self.slot = int(self.scope.name == PEER)
        with execution_lock(shared=True):
            self.launchers(check_version=False)
            if WORKFLOW.is_dir() and self.slot >= self.workflow_config()["execution"]["workflows"]:
                return
            with self.ledger.transaction() as state:
                manual = state["manual"]
            if not manual:
                self.recover()
            while not STOP:
                delay = self.config["poll_seconds"]
                try:
                    self.poll()
                except AttemptError as error:
                    if error.retry_at:
                        with self.ledger.transaction(write=True) as state:
                            state["backoff_until"] = error.retry_at
                            state["backoff_reason"] = str(error)
                        delay = max(delay, error.retry_at - time.time())
                    elif error.systemic:
                        with self.ledger.transaction(write=True) as state:
                            state["hold"] = str(error)
                        return
                    else:
                        print(str(error), file=sys.stderr, flush=True)
                end = time.monotonic() + delay
                while not STOP and time.monotonic() < end:
                    time.sleep(min(1, max(0, end - time.monotonic())))


def inspect_evidence_result(evidence):
    row = {key: evidence[key] for key in ("issue", "pr", "linked_pr", "observed_at")
           if type(evidence.get(key)) in (int, float)}
    for key in ("result", "state"):
        if isinstance(evidence.get(key), str):
            row[key] = diagnostic_text(evidence[key])
    if OID.fullmatch(evidence.get("integration_commit") or ""):
        row["integration_commit"] = evidence["integration_commit"]
    if "families" in evidence:
        row["families"] = [family for family in evidence["families"] if family in
                           ("make", "python3", "cargo test", "cargo check", "cargo fmt", "cargo clippy", "cargo build")]
    if "checks" in evidence:
        row["checks"] = [{key: diagnostic_text(check[key]) for key in ("check", "status", "version", "reason") if key in check}
                         for check in evidence["checks"][:32]]
    return row


def resource_wait_view(state, number, slot=None):
    grant = state["approvals"].get(number)
    if not grant:
        return None
    latest = grant_attempt(state["attempts"].get(number), grant)
    grant_identity = sha(json_bytes(grant))
    identity = latest["id"] if latest else grant_identity
    waits = state.get("resource_waits", {})
    keys = [number]
    if latest is None:
        keys += [f"{number}/{worker}" for worker in ((0, 1) if slot is None else (slot,))]
    rows = [waits[key] for key in keys if key in waits and waits[key]["identity"] == identity
            and waits[key].get("grant_identity", grant_identity) == grant_identity]
    if not rows or latest and latest.get("cancel"):
        return None
    row = max(rows, key=lambda item: (not item.get("recovery_at"), item["next_at"]))
    if (latest and (latest["status"] in RETRIABLE | {"accepted", "rejected", "superseded"})
            and not (latest.get("draft_pending") or latest.get("legacy_history_pending") or latest.get("retry_requested")
                     or publication.interrupted_update(latest) or publication.invalidated_closeout(latest)
                     or row.get("recovery_at"))):
        return None
    allowed = ("operation", "category", "code", "reason", "automatic", "observation", "first_at", "last_at",
               "count", "next_at", "prolonged_at", "recovery_at", "scope", "worker")
    view = {key: row[key] for key in allowed if key in row}
    if slot is None and latest is None:
        workers = {str(item["worker"]): {key: item[key] for key in allowed if key in item}
                   for item in rows if "worker" in item}
        if workers:
            view["worker_waits"] = workers
            if common := next((item for item in rows if "worker" not in item), None):
                view["common_wait"] = {key: common[key] for key in allowed if key in common}
    view["waiting_seconds"] = max(0, int((row.get("recovery_at") or time.time()) - row["first_at"]))
    view["next_action"] = ("Resource wait resolved" if row.get("recovery_at") else
                           "Check host policy and hard limits with holy health" if not row["automatic"] else
                           "Automatic retry. Check holy health if the condition persists")
    return view


def inspect_attempt(host, record, authorized, config, queue_reason=None, *, decision_status="none", decision_ref=None):
    p = record.get("progress", {})
    stage, status = p.get("stage"), record["status"]
    row = {key: record[key] for key in ("id", "status", "slot", "base", "base_tree", "implementation_left",
                                        "qualification_left", "retry_at") if key in record}
    row.update(stage=stage, reason=diagnostic_text(record.get("reason")), pending=bool(p.get("pending")),
               configuration=record["approved"].get("configuration"),
               bound_configuration=workflow.binding(record) if record["approved"].get("workflow") else None,
               source_tree=p.get("candidate", record.get("source", {})).get("source_tree"),
               corrections=p.get("corrections"), thread=record.get("thread"), reviewer_thread=record.get("reviewer_thread"),
               authorization_revision=record.get("authorization_revision"))
    if "scope" in p:
        row["scope"] = {"prerequisites": p["scope"]["prerequisites"],
                        "paths": [diagnostic_text(path) for path in p["scope"]["paths"]],
                        "qualification_command_count": len(p["scope"]["commands"])}
    for key in ("publication", "continuation", "qualification_recovery", "baseline", "comparison"):
        detail = (record if key == "publication" else p).get(key)
        if detail:
            row[key] = {name: detail[name] for name in
                        ("pr", "head", "tree", "ci_run", "ci_base", "qualified_base", "state", "previous",
                         "revision", "plan_review", "checkpoint", "file", "sha256", "failed_index")
                        if name in detail and isinstance(detail[name], (int, str))}
    if "amendment" in p:
        row["amendment"] = {key: p["amendment"][key] for key in ("path", "plan", "trigger") if key in p["amendment"]}
        if row["amendment"].get("path"):
            row["amendment"]["path"] = diagnostic_text(row["amendment"]["path"])
        allocation = next((answer.get("allocation") for answer in p.get("owner_answers", [])
                           if "amend_path" in answer), None)
        if allocation:
            row["amendment_allocation"] = allocation
    for key in ("qualification_extension", "budget_extension", "intake_extension", "plan_extension", "architecture_extension"):
        if key in p:
            row[key] = {name: p[key][name] for name in ("allocation", "original", "consumed", "additional", "new_limit")
                        if name in p[key]}
    if record.get("qualification"):
        row["qualification"] = [{key: item[key] for key in ("status", "seconds", "log", "source_tree") if key in item}
                                for item in record["qualification"]]
    if config and config["revision"] == row["bound_configuration"]:
        row["corrections_remaining"] = {
            key: max(0, (workflow.execution_policy(record)["hosted_corrections"] if key == "hosted"
                        else workflow.correction_limit(record, config, key)) - used)
            for key, used in p.get("corrections", {}).items()
        }
    elif row["bound_configuration"]:
        row["corrections_availability"] = "Bound correction limits could not be verified against the installed configuration"
    row["model_history"] = [{key: entry[key] for key in ("configuration", "role", "thread_open", "turn") if key in entry}
                            | {"settings": entry.get("role_settings", "unavailable")}
                            for entry in record.get("inference", []) if not entry.get("legacy")]
    row.update(owner_decision_required=decision_status == "available", owner_decision_status=decision_status)
    if decision_ref:
        row["owner_decision_evidence"] = decision_ref
    reviewer = next((turn for turn in reversed(p.get("turns", ())) if turn["role"] == "reviewer"), None)
    if reviewer:
        row["review"] = {key: reviewer[key] for key in ("stage", "verdict", "file", "sha256") if key in reviewer}
        try:
            answer = host.bounded_operation("inspect protected review", lambda: read_report(
                host.evidence_dir({"id": reviewer["attempt"]}), row["review"], host.bounded_evidence_read))
            row["review"].update(assessment=diagnostic_text(answer.get("assessment")),
                                 mandatory_findings=[diagnostic_text(v) for v in answer.get("A", [])[:12]],
                                 material_uncertainties=[diagnostic_text(v) for v in answer.get("B", [])[:12]])
        except (AttemptError, ResourceWait, OSError, ValueError, KeyError, TypeError):
            row["review"]["availability"] = "Protected review could not be verified"
    selected, receipts = [], []
    binding = host.evidence_context(record) if p.get("context") and config and config["revision"] == row["bound_configuration"] else {}
    check = record.get("dependency_check") or {}
    dependencies = (check["dependencies"] if check else next(
        (turn["observed_dependencies"] for turn in reversed(p.get("turns", []))
         if turn.get("evidence_input", {}).get("context") == p.get("context") and "observed_dependencies" in turn), []))
    if dependencies:
        row["dependencies"] = list(map(inspect_evidence_result, dependencies))
        row["dependency_base"] = check.get("base", record["base"])
    row["evidence"] = []
    for job in p.get("evidence_jobs", []):
        item = {key: job[key] for key in ("origin", "state", "attempts", "receipt", "previous_receipts") if key in job}
        item["requests"] = [{k: s[k] for k in ("kind", "issue", "milestone") if k in s}
                            | ({"written_reference": True} if "reference" in s else {})
                            for s in job["selectors"]]
        if job["binding"].get("response"):
            item["request_review_sha256"] = job["binding"]["response"]
        if "receipt" in job:
            try:
                report = host.bounded_operation("inspect dispatcher evidence", lambda: read_report(
                    host.evidence_dir({"id": job["binding"]["attempt"]}), job["receipt"], host.bounded_evidence_read))
                if report["binding"] != job["binding"] or report["selectors"] != job["selectors"]:
                    raise AttemptError("Evidence receipt binding changed")
                receipts.append((item, job, report))
                if binding and all(job["binding"].get(key) == value for key, value in binding.items()):
                    selected.append((job, report))
            except (AttemptError, ResourceWait, OSError, ValueError, KeyError, TypeError):
                item["availability"] = "Protected receipt could not be verified"
        row["evidence"].append(item)
    subject = reviewer.get("subject") if reviewer else None
    if not subject and reviewer and stage == "plan":
        subject = next((job["binding"]["subject"] for job, _ in selected
                        if job["binding"].get("turn") == reviewer["turn"]), None)
    families = reviewer.get("evidence_input", {}).get("families") if reviewer else None
    if families is None:
        families = next((job["binding"]["families"] for job, _ in selected
                         if subject and job["binding"]["subject"] == subject), None)
    applicability = current_evidence(selected, subject=subject, families=families, dependencies=dependencies, at=time.time())
    for item, job, report in receipts:
        item["results"] = [inspect_evidence_result(data["evidence"]) | {
            "applicability": applicability.get((job["receipt"]["sha256"], i), "historical")}
            for i, data in enumerate(report["results"])]
    recovery, action = "none", None
    if not authorized and status not in ("accepted", "superseded", "rejected"):
        action = "Verify or renew the issue authorization before continuing"
    elif status == "answered" and queue_reason:
        recovery, action = "deferred", diagnostic_text(queue_reason)
    elif status == "answered" or (status == "running" and "pending_evidence" in p):
        recovery, action = "automatic", "Wait for the original worker to continue"
    elif row["owner_decision_required"]:
        action = f'Run holy question {record["issue"]}'
    elif p.get("pending"):
        action = "Reconcile the recorded native turn before retrying"
    elif status == "plan-approved" and row["reason"].startswith("Waiting for prerequisite"):
        recovery, action = "waiting-prerequisite", "Wait for prerequisite integration"
    elif status == "blocked" and reviewer and stage == "plan" and config:
        try:
            workflow.plan_review_checkpoint(record, reviewer["sha256"])
            if row["review"].get("availability") or row["review"].get("mandatory_findings") or not row["review"].get("material_uncertainties"):
                raise AttemptError("Independent review is not an evidence-only stop")
            recovery = "eligible" if config["revision"] == row["bound_configuration"] else "compatible-continuation-required"
            action = f'Run holy retry {record["issue"]} --review-recovery {record["id"]} {reviewer["sha256"]} with evidence selectors'
        except AttemptError:
            pass
    if (status == "blocked" and authorized and action is None and config and p.get("evidence_jobs")
            and config["revision"] == row["bound_configuration"]):
        try:
            job = host.bounded_operation("inspect evidence recheck", lambda: host.evidence_recheck(record))
            if job:
                digest = job["binding"].get("response", p["turns"][-1]["sha256"])
                recovery = "evidence-recheck"
                action = f'After repairing the evidence source, run holy retry {record["issue"]} --review-evidence-recheck {record["id"]} {digest}'
        except (AttemptError, ResourceWait, OSError, ValueError, KeyError, TypeError):
            row["evidence_availability"] = "Evidence recheck eligibility could not be verified"
    row.update(recovery=recovery, next_action=action)
    return row


def show(host, args):
    if args.action == "inspect":
        with host.ledger.transaction() as state:
            key = str(args.issue)
            history = state["attempts"].get(key, [])
            grant = state["approvals"].get(key)
            reason = state["queue"].get(key)
        if not history and not grant:
            raise AttemptError("Issue has no grant or history")
        try:
            config = host.workflow_config() if any(r["approved"].get("workflow") for r in history) else None
        except (AttemptError, OSError, ValueError, KeyError, TypeError):
            config = None
        decision_status, decision_ref = "none", None
        if history and history[-1]["approved"] == grant and owner_decision_checkpoint(history[-1]):
            try:
                question = host.bounded_operation("inspect owner question", lambda: host.owner_question(state, args.issue))
                decision_status = "available"
                decision_ref = {key: question["binding"][key] for key in ("attempt", "file", "sha256")
                                if key in question["binding"]}
            except (AttemptError, ResourceWait, OSError, ValueError, KeyError, TypeError):
                decision_status = "unavailable"
        rows = [inspect_attempt(host, r, r["approved"] == grant, config if r["approved"].get("workflow") else None,
                                reason if i == len(history)-1 else None,
                                decision_status=decision_status if i == len(history)-1 else "none",
                                decision_ref=decision_ref if i == len(history)-1 else None) for i, r in enumerate(history)]
        output = dict(issue=args.issue, authorized=bool(grant), status=rows[-1]["status"] if rows else "queued",
                      queue_reason=diagnostic_text(reason), attempts=rows)
        if wait := resource_wait_view(state, key):
            output["resources"] = wait
        print(json_bytes(output).decode(), end="")
        return
    if args.action == "question":
        with host.ledger.transaction() as snapshot:
            state = snapshot
        question = host.bounded_operation("read owner question", lambda: host.owner_question(state, args.issue))
        print(json_bytes(question).decode(), end="")
        return
    if args.action == "configuration":
        with host.ledger.transaction() as state:
            info = {"activated": state.get("configurations", {})}
        if WORKFLOW.is_dir():
            active = host.workflow_config()
            info.update({k: active[k] for k in ("revision", "source", "files", "programs")})
            info["config"] = (WORKFLOW / "config.toml").read_text()
        print(json_bytes(info).decode(), end="")
        return
    if args.action == "revision":
        issue = host.github.issue(args.issue)
        info = {"issue": args.issue, "revision": revision(issue),
                "eligible": issue["state"] == "open" and LABEL in {label["name"] for label in issue["labels"]},
                "title": issue["title"], "body": issue.get("body") or ""}
        with host.ledger.transaction() as state:
            key = str(args.issue)
            history = state["attempts"].get(key)
            if history and history[-1]["status"] == "rejected":
                info.update(fresh_after(history, state["approvals"].get(key),
                                        state.get("fresh_clarifications"), info["revision"]))
        if WORKFLOW.is_dir():
            config = host.workflow_config()
            info.update(configuration=config["revision"], source=config["source"],
                        hosted_corrections=config["corrections"]["hosted"],
                        implementation_seconds=host.config["implementation_seconds"],
                        qualification_seconds=host.config["qualification_seconds"],
                        base=host.github.get(f"/commits/{host.base_branch}")[0]["sha"])
        print(json_bytes(info).decode(), end="")
        return
    if args.action != "status":
        with host.ledger.transaction() as state:
            record = state["attempts"][str(args.issue)][args.attempt-1]
        data = host.bounded_operation("export protected evidence", lambda: export_evidence(host, args, record))
    else:
        with host.ledger.transaction() as state:
            used = sum(occupies(h[-1]) for h in state["attempts"].values() if h)
            waits = {number: view for number in state["approvals"]
                     if (view := resource_wait_view(state, number))}
            data = json_bytes(dict(state, backlog={"used": used, "limit": host.config["backlog"]},
                                   resource_status=waits))
    sys.stdout.buffer.write(data)


def export_evidence(host, args, record):
    review_files = {"review.json", "candidate.patch", "staged.patch", "unstaged.patch"}
    if (args.action == "packet" or args.file in review_files) and record["status"] not in REVIEW_PACKET_STATES:
        raise AttemptError("This attempt is not review-ready")
    folder = host.evidence_dir(record)
    if re.fullmatch(r"hosted-[1-9]\d*-(master[.]patch|job-\d+[.]log|ag2-\d+-[a-z0-9.-]+)", args.file or ""):
        manifest = args.file.split("-", 2)[1]
        report = host.bounded_evidence_read(folder / f"hosted-{manifest}.json", AUTHORITY_UID)
        if args.file not in json.loads(report)["evidence"]["files"]:
            raise AttemptError("Unknown hosted evidence file")
    elif re.fullmatch(r"dispatcher-evidence-[1-9]\d*-[1-9]\d*\.json", args.file):
        refs = [ref for job in record.get("progress", {}).get("evidence_jobs", [])
                for ref in [*job.get("previous_receipts", []), job.get("receipt", {})]]
        if not any(ref.get("file") == args.file for ref in refs):
            raise AttemptError("Unknown dispatcher evidence receipt")
    elif args.file not in review_files | {"requirements.json", "instructions.txt"} and not re.fullmatch(
            r"(workflow|hosted|review)-[1-9]\d*[.]json", args.file) and not re.fullmatch(
            r"(?:baseline|comparison)-[1-9]\d*[.]json|(?:qualification|baseline)-([1-9]\d*-)?[1-9]\d*[.]log|"
            r"baseline-[1-9]\d*-retry-[1-9]\d*[.]log|qualification-recovery-[1-9]\d*-[1-9]\d*[.]log",
            args.file) and not re.fullmatch(
            r"candidate-[1-9]\d*[.](json|patch)|candidate-recovery-[1-9]\d*[.]json|"
            r"(?:integration-[1-9]\d*|candidate-[1-9]\d*-integration)[.]patch", args.file):
        raise AttemptError("Unknown evidence file")
    return host.bounded_evidence_read(folder / args.file, AUTHORITY_UID)


def control(host, args):
    scope = host.in_slice()
    host._diagnostic_scope = scope
    action = args.action
    if action == "answer":
        request = json.load(sys.stdin)
        return host.bounded_operation("verify owner answer", lambda: host.answer(args.issue, request))
    if action in ("recover-plan", "recheck-plan-evidence"):
        request = json.load(sys.stdin)
        return host.bounded_operation("verify retained plan recovery", lambda: host.recover_plan_review(
            args.issue, request, recheck=action == "recheck-plan-evidence"))
    if action == "health":
        print(json.dumps(host.diagnostics()))
        return
    if action == "activate":
        print(host.activate(json.load(sys.stdin)))
        return
    if action == "initialize":
        host.ledger.initialize()
        return
    if action == "dispose":
        return host.dispose_review(args.issue, args.reason, args.merged_pr)
    if action in ("reconcile", "manual-begin"):
        host.storage()
        with execution_lock():
            return update_controls(host, args)
    return update_controls(host, args)


def update_controls(host, args):
    action = args.action
    expected = None
    approved = None
    publication_record = None
    if action == "approve":
        raw = sys.stdin.buffer.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise AttemptError("Approval record exceeds input limit")
        approved = approval(json.loads(raw))
        if approved.get("workflow") and approved["configuration"] != host.workflow_config()["revision"]:
            raise AttemptError("Approval differs from installed WorkflowV2 configuration")
        with host.ledger.transaction() as state:
            expected = (state["generation"], state["approvals"].get(str(approved["issue"])))
            history = state["attempts"].get(str(approved["issue"]))
        if approved.get("workflow") == workflow.AUTONOMOUS:
            prior = fresh_after(history, expected[1], state.get("fresh_clarifications"),
                                approved["revision"]) if history else {}
            if {k: approved[k] for k in ("fresh_after", "clarification_sha256") if k in approved} != prior:
                raise AttemptError("Approval does not match the latest discontinued attempt")
            if approved["hosted_corrections"] > host.workflow_config()["corrections"]["hosted"]:
                raise AttemptError("Autonomous approval exceeds the hosted budget")
            if host.github.get(f"/commits/{host.base_branch}")[0]["sha"] != approved["base"]:
                raise AttemptError("Review current master before granting autonomous execution")
        elif history and history[-1]["approved"].get("workflow") == workflow.AUTONOMOUS:
            raise AttemptError("Use the existing autonomous attempt. Do not overwrite its authority.")
        if approved.get("workflow") == workflow.PUBLISH:
            if not history or expected[1] != history[-1]["approved"]:
                raise AttemptError("No current draft authority to continue")
            draft = history[-1]
            approved = host.bounded_operation("verify operator publication authority",
                                              lambda: host.publication_approval(draft, approved))
            index = len(history) + 1
            progress = deepcopy(draft["progress"])
            progress["corrections"]["hosted"] = 0
            publication_record = dict(draft, id=f'{draft["issue"]}-{index}-{secrets.token_hex(4)}',
                                      number=index, started=time.time(), status=publication.PUBLISHING,
                                      approved=approved, authorization_revision=sha(json_bytes(approved)),
                                      progress=progress, publication={"paths": [
                                          row[2] for row in progress["candidate"]["changed_files"]]})
            publication_record.pop("ended", None)
        if approved.get("workflow") == workflow.CONTINUE:
            if not history:
                raise AttemptError("No plan-approved attempt to continue")
            plan = next((h for h in history if h["id"] == approved["plan_attempt"]), None)
            if not plan or (plan != history[-1] and history[-1]["approved"] != approved):
                raise AttemptError("Continuation requires the original plan-approved attempt")
            if plan.get("status") != "plan-approved":
                raise AttemptError("An independently approved plan is required")
            host.bounded_operation("verify operator continuation", lambda: workflow.verify_plan(
                plan, approved, host.answers(plan["progress"])))
        issue = host.github.issue(approved["issue"])
        if approved.get("scope_from_plan") and approved["slug"] != workflow.branch_slug(issue["title"]):
            raise AttemptError("Autonomous branch must match the issue title")
        if (revision(issue) != approved["revision"] or issue["state"] != "open"
                or (approved.get("workflow") == workflow.AUTONOMOUS
                    and LABEL not in {label["name"] for label in issue["labels"]})):
            raise AttemptError("Approval revision differs from the open issue")
    elif action == "manual-begin":
        with host.ledger.transaction() as state:
            history = state["attempts"].get(str(args.issue)) or []
            if history and "progress" in history[-1]:
                raise AttemptError("WorkflowV2 approval cannot authorize manual implementation")
            if state["manual"] or not history or history[-1]["status"] not in RETRIABLE or not history[-1]["thread"]:
                raise AttemptError("No retained thread is available for manual continuation")
            expected = history[-1]
        if host.other_work():
            raise AttemptError("Stop existing engineering work before reserving manual continuation")
        host.verify_workspace(expected)
    elif action == "manual-end":
        with host.ledger.transaction() as state:
            expected = state["manual"]
        if host.other_work():
            raise AttemptError("Manual Codex or build processes still exist")
    elif action == "reconcile" and host.other_work():
        raise AttemptError("Stop manual engineering processes before reconciling")

    manual = None
    with host.ledger.transaction(write=True, repair=action == "reconcile") as state:
        if action == "reconcile":
            state.update(paused=True, manual=None, hold="Restored. Audit workspaces and reapprove issues.",
                         approvals={}, queue={})
            for history in state["attempts"].values():
                latest = history[-1]
                latest.pop("retry_requested", None)
                if latest["status"] in ACTIVE:
                    latest.update(status="interrupted", reason="Restored checkpoint. Audit candidate source.",
                                  implementation_left=0, qualification_left=0, ended=time.time())
        elif action == "approve":
            key = str(approved["issue"])
            if (state["generation"], state["approvals"].get(key)) != expected:
                raise AttemptError("Approval changed during verification. Read current state before retrying.")
            if publication_record:
                host.evidence_dir(publication_record, create=True)
                state["attempts"][key].append(publication_record)
            if "fresh_after" in approved:
                state["queue"].pop(key, None)
            state["approvals"][key] = approved
        elif action == "withdraw":
            state["approvals"].pop(str(args.issue), None)
        elif action == "pause":
            state["paused"] = True
        elif action == "resume":
            if state["manual"]:
                raise AttemptError("End manual continuation before resuming automation")
            state.update(paused=False, hold=None)
        elif action == "manual-end":
            if state["manual"] != expected:
                raise AttemptError("Manual reservation changed during verification")
            state["manual"] = None
        else:
            history = state["attempts"].get(str(args.issue)) or []
            if not history:
                raise AttemptError("Unknown issue attempt")
            record = history[-1]
            if action == "manual-begin":
                if state["manual"] or record != expected:
                    raise AttemptError("No retained thread is available for manual continuation")
                state.update(paused=True, manual=record["id"])
                manual = {key: record[key] for key in ("workspace", "thread")}
            elif action == "cancel":
                if record["status"] not in ACTIVE:
                    raise AttemptError("Attempt is not running")
                record["cancel"] = True
            elif action == "retry":
                progress = record.get("progress")
                resolved = getattr(args, "resolved_turn", None)
                request = getattr(args, "qualification_recovery", None)
                recovery = (progress or {}).get("qualification_recovery")
                if request:
                    attempt, operation = request
                    host.workflow_record(state, record)
                    required, queued = {"preflight": ("authorized", "preflight"), "execute": ("ready", "queued")}[operation]
                    publication.require(recovery and "manifest" not in recovery and record["id"] == attempt
                                        and record["status"] == "blocked" and recovery["state"] == required
                                        and not progress["pending"] and not progress["finished"]
                                        and not state["manual"] and not state["hold"]
                                        and workflow.binding(record) == host.workflow_config()["revision"]
                                        and min(record["implementation_left"], record["qualification_left"]) > 0,
                                        "No matching qualification recovery checkpoint for this request")
                    recovery["state"] = queued
                    record.update(status="answered", reason=None, retry_at=0)
                    return
                if recovery and "manifest" not in recovery:
                    raise AttemptError("Use the explicit qualification recovery controls for this attempt")
                if resolved:
                    host.workflow_record(state, record)
                    entry = (record.get("inference") or [{}])[-1]
                    publication.require(record["status"] == "blocked" and not state["manual"]
                                        and progress and progress["pending"] and not progress["finished"]
                                        and entry.get("turn") == resolved and entry.get("classification") == "policy"
                                        and entry["outcome"] in ("failed", "submitted") and not entry["writable"]
                                        and not entry.get("resolved") and entry["retry"] < host.retry_limit(record)
                                        and host.matches_turn(record, entry)
                                        and workflow.binding(record) == host.workflow_config()["revision"]
                                        and min(record["implementation_left"], record["qualification_left"]) > 0,
                                        "No matching unresolved read-only denial within this grant")
                    entry["resolved"] = time.time()
                    record.update(status=publication.CI if progress["stage"] == "premerge" else "answered",
                                  reason="Recheck resolved native restriction", retry_at=0)
                    return
                if "publication" in record:
                    if record["status"] == "blocked" and not record.get("resume_status"):
                        # Reinspect new evidence once. Leave the owner-merge refresh budget intact.
                        pub = record["publication"]
                        publication.require("recheck" not in pub and "supplement" not in pub and host.retry_limit(record) > 0
                                            and state["approvals"].get(str(args.issue)) == record["approved"]
                                            and not state["manual"] and record["implementation_left"] > 0
                                            and record["qualification_left"] > 0,
                                            "Premerge retry unavailable or exhausted")
                        host.premerge_checkpoint(record)
                        pub.update(recheck=progress["hosted_sha256"], submitted=time.time())
                        record.update(status=publication.CI, reason=None)
                        return
                    # The other owner merge can invalidate a previously ready PR.
                    # Only restart CI inspection on the same draft, never restore its old readiness.
                    prior_ready = record["publication"].get("readiness_invalidated", {}).get("review")
                    refresh = (record["approved"]["workflow"] == workflow.AUTONOMOUS
                               and record["status"] == "blocked" and record.get("resume_status") == workflow.READY
                               and progress["finished"] and (prior_ready or record["publication"].get("ready_sha256"))
                               == progress["hosted_sha256"])
                    if (record.get("draft_pending")
                            or progress["pending"]
                            or record.get("publication_retries", 0) >= host.retry_limit(record)
                            or state["approvals"].get(str(args.issue)) != record["approved"] or state["manual"]
                            or (not refresh and (record["status"] not in ("interrupted", "awaiting")
                                or record.get("resume_status") not in (publication.PUBLISHING, publication.CI,
                                                                      workflow.CHECKED)))
                            or record["implementation_left"] <= 0 or record["qualification_left"] <= 0):
                        raise AttemptError("Cannot replay an uncertain or concluded publication turn")
                    if refresh:
                        record["resume_status"] = publication.CI
                        record["publication"]["submitted"] = time.time()
                        record["publication"].pop("ready_sha256", None)
                    # Preserve the publication identity, deterministic Git inputs and existing PR.
                    record.update(status=record.pop("resume_status"), reason=None,
                                  publication_retries=record.get("publication_retries", 0) + 1)
                    return
                if progress and (progress["pending"] or progress.get("finished")):
                    raise AttemptError("Cannot replay an uncertain or concluded WorkflowV2 turn. Inspect evidence.")
                if (record["status"] not in RETRIABLE or (not progress and not record["thread"])
                        or sum(h["approved"] == record["approved"] for h in history) > host.retry_limit(record)
                        or record["implementation_left"] <= 0
                        or record["qualification_left"] <= 0 or state["manual"]):
                    raise AttemptError("This attempt is not eligible for a bounded retry")
                record["retry_requested"] = True
    if manual:
        print(json.dumps(manual))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=[
        "run", "initialize", "revision", "status", "approve", "withdraw", "pause", "resume",
        "cancel", "retry", "packet", "evidence", "dispose", "manual-begin", "manual-end", "reconcile",
        "configuration", "activate", "health", "question", "answer", "inspect", "recover-plan", "recheck-plan-evidence",
    ])
    parser.add_argument("issue", type=int, nargs="?")
    parser.add_argument("attempt", type=int, nargs="?", default=1)
    parser.add_argument("file", nargs="?", default="review.json")
    parser.add_argument("--reason")
    parser.add_argument("--resolved-turn", type=str)
    parser.add_argument("--qualification-recovery", nargs=2, metavar=("ATTEMPT", "OPERATION"))
    parser.add_argument("--merged-pr", type=int)
    if len(sys.argv) > 1 and sys.argv[1] == "snapshot":
        if os.getuid() == 0:
            sys.exit("Snapshot must run as the engineering account")
        os.environ["HOLY_HS5_EXPORT"] = sys.argv[4]
        if len(sys.argv) > 5:
            os.environ["HOLY_HS5_BOUNDED"] = sys.argv[5]
        try:
            sys.stdout.buffer.write(json_bytes(source_snapshot(Path.cwd(), sys.argv[2], json.loads(sys.argv[3]))))
        except (BoundedLimit, MemoryError):
            sys.exit(75)
        except (AttemptError, OSError, ValueError) as error:
            sys.exit(f"Source snapshot failure ({type(error).__name__})")
        return
    args = parser.parse_args()
    if args.resolved_turn is not None and (args.action != "retry" or not THREAD_ID.fullmatch(args.resolved_turn)):
        parser.error("Specify the exact resolved turn with retry")
    if args.qualification_recovery and (args.action != "retry" or args.resolved_turn
            or args.qualification_recovery[1] not in ("preflight", "execute")):
        parser.error("Specify an attempt and preflight or execute with retry")
    if os.getuid() != 0:
        parser.error("Use the pinned administrator SSH login")
    if args.action in ("revision", "withdraw", "cancel", "retry", "packet", "evidence", "dispose", "manual-begin",
                       "question", "answer", "inspect", "recover-plan", "recheck-plan-evidence"):
        if args.issue is None or args.issue < 1 or args.attempt < 1:
            parser.error("A positive issue and attempt number are required")
    if args.action == "dispose":
        if not args.reason or (args.merged_pr is not None and args.merged_pr < 1):
            parser.error("Disposition requires --reason and an optional positive --merged-pr")
    elif args.reason is not None or args.merged_pr is not None:
        parser.error("--reason and --merged-pr are only for dispose")
    os.umask(0o077)
    try:
        host = Host()
        if args.action == "run":
            host.storage()
            for signum in (signal.SIGINT, signal.SIGTERM):
                signal.signal(signum, request_stop)
            host.run()
        elif args.action in ("revision", "status", "packet", "evidence", "configuration", "question", "inspect"):
            if args.action not in ("status", "configuration"):
                scope = cgroup(service=False)
                if scope != Path("/sys/fs/cgroup"):
                    host._diagnostic_scope = scope
            show(host, args)
        else:
            control(host, args)
    except (AttemptError, ResourceWait, OSError, ValueError, KeyError, IndexError) as error:
        sys.exit(str(error) if isinstance(error, (AttemptError, ResourceWait)) else
                 f"HS5 could not complete the operation ({type(error).__name__})")


def request_stop(*_):
    global STOP
    STOP = True


if __name__ == "__main__":
    main()
