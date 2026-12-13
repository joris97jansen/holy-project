#!/usr/bin/python3
"""Operate one owner-approved Borrowser issue at a time."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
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
from threading import Thread
import time
import tomllib
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

# Isolated Python deliberately excludes the script directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from hs5_runtime import (
    AppServer, AttemptError, EVIDENCE_LIMIT, Runner, git, git_text, json_bytes, materialize_tree,
    sha, source_snapshot, verify_materialized,
)


REPO = "joris97jansen/borrowser"
REPO_ID = 1050868341
LABEL = "holy-server-ready"
REMOTE = f"https://github.com/{REPO}.git"
REF = "refs/holy-hs5/master"
MOUNT = Path("/srv/engineering")
STATE = MOUNT / ".holy-hs5"
ANCHOR = Path("/var/lib/holy-hs5")
CODEX = Path("/usr/local/lib/holy-hs5/codex/bin/codex")
QUALIFICATION = MOUNT / ".holy-hs5-qualification"
RUST = Path("/usr/local/lib/holy-hs5/rust-1.92.0/bin")
POLICY = Path("/etc/codex/requirements.toml")
PYTHON = "/usr/bin/python3"
SETTINGS = Path("/etc/holy-hs5/settings.json")
UNIT = "holy-hs5.service"
GUARD = "/usr/local/bin/holy-engineering-shell"
SYSTEMCTL = "/usr/bin/systemctl"
OID = re.compile(r"[0-9a-f]{40}")
ACTIVE = {"creating", "running", "qualifying", "stopping"}
RETRIABLE = {"awaiting", "failed", "blocked", "cancelled", "interrupted"}
REVIEW_PACKET_STATES = {"review-ready", "accepted", "superseded", "rejected"}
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
def execution_lock():
    with os.fdopen(os.open(STATE / "execution-lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
                           0o600), "rb") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise AttemptError("HS5 execution slot already held") from error
        yield


def private_read(path, owner, limit=EVIDENCE_LIMIT):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & 0o077
                or info.st_nlink != 1):
            raise AttemptError(f"Unsafe authority file {path.name}", systemic=True)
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

    def finish_review(self, record, **changes):
        with self.transaction(write=True) as state:
            latest = state["attempts"][str(record["issue"])][-1]
            if latest["id"] != record["id"] or latest["status"] != "review-ready":
                return False
            latest.update(changes)
            record.update(changes)
            return True


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class GitHub:
    def __init__(self):
        # Borrowser is public. The dispatcher has no token and the worker inherits none.
        self.client = build_opener(NoRedirect())
        self.remaining = None
        self.reset = 0

    def reserve(self, count):
        if self.remaining is not None and time.time() < self.reset and self.remaining < count:
            raise AttemptError("GitHub read quota cannot cover the required checks", "awaiting", True,
                               self.reset + 1)

    def observe_quota(self, headers):
        remaining, reset = headers.get("X-RateLimit-Remaining", ""), headers.get("X-RateLimit-Reset", "")
        if remaining.isdecimal() and reset.isdecimal():
            self.remaining, self.reset = int(remaining), int(reset)

    def get(self, suffix):
        self.reserve(1)
        url = f"https://api.github.com/repos/{REPO}{suffix}"
        try:
            request = Request(url, headers={"Accept": "application/vnd.github+json",
                                           "X-GitHub-Api-Version": "2022-11-28",
                                           "User-Agent": "holy-hs5"})
            with self.client.open(request, timeout=12) as response:
                self.observe_quota(response.headers)
                data = response.read(8 * 1024 * 1024 + 1)
                if len(data) > 8 * 1024 * 1024:
                    raise AttemptError("GitHub response exceeds limit", systemic=True)
                return json.loads(data), response.headers.get("Link", "")
        except HTTPError as error:
            self.observe_quota(error.headers)
            if error.code == 429 or (error.code == 403 and (
                    error.headers.get("Retry-After") or error.headers.get("X-RateLimit-Remaining") == "0")):
                now = int(time.time())
                retry = error.headers.get("Retry-After", "")
                reset = error.headers.get("X-RateLimit-Reset", "")
                until = max(now + 300, now + int(retry) if retry.isdecimal() else 0,
                            int(reset) if reset.isdecimal() else 0)
                raise AttemptError("GitHub read quota reached", "awaiting", True, until) from error
            if error.code in (401, 403, 404) or 300 <= error.code < 400:
                raise AttemptError(f"GitHub repository access returned HTTP {error.code}",
                                   "awaiting", True) from error
            raise AttemptError(f"GitHub read returned HTTP {error.code}", "awaiting", True,
                               int(time.time()) + 600) from error
        except (URLError, TimeoutError, ValueError) as error:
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
                info.get("private")) != (REPO_ID, REPO, "master", False):
            raise AttemptError("Unexpected GitHub repository identity", systemic=True)

    def issue(self, number):
        issue, _ = self.get(f"/issues/{number}")
        if (issue.get("number") != number or "pull_request" in issue
                or issue.get("repository_url") != f"https://api.github.com/repos/{REPO}"):
            raise AttemptError(f"Unexpected GitHub issue identity for #{number}", systemic=True)
        return issue


def revision(issue):
    return sha(json_bytes([issue["title"], issue.get("body") or ""]))


def approval(data):
    if not isinstance(data, dict):
        raise AttemptError("Approval must be a JSON object")
    number = data.get("issue")
    if type(number) is not int or number < 1:
        raise AttemptError("An exact positive issue number is required")
    if (not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,64}", data.get("slug", ""))
            or not re.fullmatch(r"[0-9a-f]{64}", data.get("revision", ""))):
        raise AttemptError("Approval requires a branch slug and a SHA-256 requirements revision")
    prerequisites = data.get("prerequisites")
    if not isinstance(prerequisites, dict):
        raise AttemptError("List prerequisites explicitly, including an empty object")
    for issue, pr in prerequisites.items():
        if not issue.isdecimal() or int(issue) in (0, number) or type(pr) is not int or pr < 1:
            raise AttemptError("Prerequisites map issue numbers to accepted PR numbers")
    commands = data.get("commands")
    if not isinstance(commands, list) or not 1 <= len(commands) <= 24:
        raise AttemptError("Approval requires at least one bounded local qualification command")
    for argv in commands:
        if (not isinstance(argv, list) or not argv or len(argv) > 64
                or not all(isinstance(arg, str) and 0 < len(arg) <= 4096 and "\0" not in arg for arg in argv)
                or argv[0] not in ("cargo", "make", "python3", "bash", "git")):
            raise AttemptError("Use literal argv arrays with an approved local executable")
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
    return {"issue": number, "slug": data["slug"], "revision": data["revision"], "commands": commands,
            "prerequisites": prerequisites, "remaining": remaining, "ignored_inputs": extra}


def cgroup():
    scope = Path("/proc/self/cgroup").read_text().strip().removeprefix("0::")
    if not scope.startswith("/user.slice/") or not scope.endswith(".service"):
        raise AttemptError("HS5 requires a service in the engineering slice", systemic=True)
    return Path("/sys/fs/cgroup") / scope.lstrip("/")


class Host:
    def __init__(self):
        self.account = pwd.getpwnam("holy-engineer")
        self.home = Path(self.account.pw_dir)
        self.workspace = self.home / "hs5-worktrees"
        self.canonical = self.home / "hs5-source"
        self.scope = None
        self.config = json.loads(private_read(SETTINGS, 0))
        self.ledger = Ledger(STATE, ANCHOR, self.storage)
        self.github = GitHub()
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

    def storage(self):
        if self.platform.run([GUARD, "--check"], "/", check=False, timeout=10)[0]:
            raise AttemptError("Verified encrypted Volume is unavailable", systemic=True)
        safe_directory(STATE, 0)
        safe_directory(ANCHOR, 0)
        if STATE.stat().st_dev != MOUNT.stat().st_dev:
            raise AttemptError("HS5 state is outside the verified Volume", systemic=True)

    def in_slice(self):
        scope = cgroup()
        if scope.parent.name != f"user-{self.account.pw_uid}.slice":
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
        for entry in Path("/proc").iterdir():
            if not entry.name.isdecimal() or int(entry.name) in own:
                continue
            try:
                if entry.stat().st_uid != self.account.pw_uid:
                    continue
                name = (entry / "comm").read_text().strip()
                if re.match(r"^(codex($|-)|cargo($|-)|rustc$|rustdoc$|clippy-driver$)", name):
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
        backup = private_read(MOUNT / ".holy-backup/last-success", 0, 1024).split()
        if (len(backup) != 3 or not backup[0].isdigit() or not re.fullmatch(rb"[0-9a-f]{64}", backup[1])
                or not 0 <= time.time() - int(backup[0]) <= 5400
                or self.platform.run([SYSTEMCTL, "is-active", "--quiet", "holy-backup.timer"], "/",
                                     check=False)[0]
                or self.platform.run([SYSTEMCTL, "show", "-p", "Result", "--value",
                                      "holy-backup.service"], "/")[1].strip() != b"success"):
            raise AttemptError("HS4 backup is unhealthy", systemic=True)
        if self.members() or self.other_work():
            raise AttemptError("Engineering workload already exists", "awaiting")
        available = re.search(r"(?m)^MemAvailable:\s+(\d+) kB$", Path("/proc/meminfo").read_text())
        if not available or int(available[1]) < self.config.get("available_mib", 3072) * 1024:
            raise AttemptError("Insufficient available host memory for a new workload", "awaiting")

    def launchers(self):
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
        if self.worker.run([CODEX, "--version"], "/")[1].splitlines()[-1:] != [b"codex-cli 0.175.0"]:
            raise AttemptError("Pinned Codex version mismatch", systemic=True)
        if sha(POLICY.read_bytes()) != self.config["policy_digest"]:
            raise AttemptError("Managed Codex policy differs from the installed HS5 policy", systemic=True)

    def git(self, cwd, *args):
        return git_text(self.worker, cwd, *args, timeout=120)

    def baseline(self):
        self.github.verify()
        self.verify_git_config()
        tip, _ = self.github.get("/commits/master")
        base = tip.get("sha", "")
        if not OID.fullmatch(base):
            raise AttemptError("Invalid Borrowser master identity", systemic=True)
        self.git(self.canonical, "fetch", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head",
                 REMOTE, f"+refs/heads/master:{REF}")
        if (self.git(self.canonical, "rev-parse", REF) != base
                or self.git(self.canonical, "rev-parse", f"{base}^{{tree}}") != tip["commit"]["tree"]["sha"]):
            raise AttemptError("Borrowser master moved during fetch. Recheck on the next poll.",
                               "awaiting")
        return base, tip["commit"]["tree"]["sha"]

    def verify_git_config(self):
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

    def conflicts(self, number, exclude=None, allowed_pr=None):
        refs = self.git(self.canonical, "for-each-ref", "--format=%(refname)", "refs/heads")
        operator = self.home / "borrowser"
        if operator.is_dir():
            refs += "\n" + self.git(operator, "for-each-ref", "--format=%(refname)", "refs/heads")
        for ref in refs.splitlines():
            branch = ref.removeprefix("refs/heads/")
            if branch != exclude and re.search(rf"(?:^|/){number}(?:-|$)", branch):
                raise AttemptError(f"Existing local branch {branch}")
        for event in self.github.pages(f"/issues/{number}/timeline"):
            linked = pull_number(event)
            if linked is not None and linked != allowed_pr:
                raise AttemptError(f"Existing linked pull request #{linked}")
            commit = event.get("commit_id") or ""
            if event.get("event") in ("closed", "referenced") and OID.fullmatch(commit):
                if not git(self.worker, self.canonical, "merge-base", "--is-ancestor", commit, REF,
                           check=False)[0]:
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

    def authorized(self, approved, base, candidate=None):
        number = approved["issue"]
        issue = self.authorized_issue(approved)
        decisions = []
        dependencies = {str(item["number"]) for item in self.github.pages(f"/issues/{number}/dependencies/blocked_by")
                        if self.dependency_repo(item)}
        if not dependencies <= approved["prerequisites"].keys():
            raise AttemptError("Native prerequisite lacks an approved merge PR mapping")
        for dep, pull in sorted(approved["prerequisites"].items()):
            issue_dep = self.github.issue(int(dep))
            merged, _ = self.github.get(f"/pulls/{pull}")
            commit = merged.get("merge_commit_sha") or ""
            linked = any(pull_number(event) == pull for event in self.github.pages(f"/issues/{dep}/timeline"))
            if (issue_dep.get("state") != "closed" or issue_dep.get("state_reason") != "completed"
                    or not merged.get("merged") or merged["base"]["ref"] != "master"
                    or not linked or not OID.fullmatch(commit) or git(
                        self.worker, self.canonical, "merge-base", "--is-ancestor", commit, base,
                        check=False)[0]):
                raise AttemptError(f"Prerequisite #{dep} lacks accepted integration in selected master")
            decisions.append({"issue": int(dep), "pr": pull, "integration_commit": commit})
        self.conflicts(number, exclude=candidate["branch"] if candidate else None)
        return issue, decisions

    @staticmethod
    def dependency_repo(item):
        if item.get("repository_url") != f"https://api.github.com/repos/{REPO}":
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

    def snapshot(self, record, export=False, timeout=180, tick=lambda: None):
        self.verify_workspace(record)
        argv = [PYTHON, "-I", str(Path(__file__).resolve()), "snapshot",
                record["base"], json.dumps(record["approved"]["ignored_inputs"]), str(int(export))]
        status, output = self.worker.run(argv, record["workspace"], timeout=timeout, check=False,
                                         limit=EVIDENCE_LIMIT, tick=tick, merge_stderr=False)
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
    def qualification_workspace(self, record, candidate, remaining):
        self.storage()
        root = QUALIFICATION
        info = root.lstat()
        if (root.resolve() != root or not stat.S_ISDIR(info.st_mode) or info.st_uid != AUTHORITY_UID
                or info.st_mode & 0o022 or info.st_dev != MOUNT.stat().st_dev):
            raise AttemptError("Unsafe qualification workspace parent", systemic=True)
        source, output = root / "source", root / "output"
        for parent in source.parents:
            if any(os.path.lexists(parent / ".cargo" / name) for name in ("config", "config.toml")):
                raise AttemptError("Ancestor Cargo configuration would affect qualification", systemic=True)

        def clear():
            if self.members():
                raise AttemptError("Qualification processes remain in the service cgroup", "interrupted", True)
            for path in (source, output):
                if os.path.lexists(path):
                    if path.is_symlink() or not path.is_dir():
                        raise AttemptError("Unexpected qualification scratch path", systemic=True)
                    shutil.rmtree(path)

        clear()
        try:
            source.mkdir(mode=0o755)
            entries = materialize_tree(self.worker, record["workspace"], candidate["source_tree"],
                                       source, remaining)
            verify_materialized(source, entries)
            output.mkdir(mode=0o700)
            cargo_home = output / "cargo"
            for directory in (output / "home", output / "tmp", cargo_home):
                directory.mkdir(mode=0o700)
            environment = {
                "HOME": str(output / "home"), "XDG_CONFIG_HOME": str(output / "home/.config"),
                "CARGO_HOME": str(cargo_home), "CARGO_TARGET_DIR": str(output / "target"),
                "TMPDIR": str(output / "tmp"), "PATH": f"{RUST}:/usr/bin:/bin", "LC_ALL": "C.UTF-8",
                "CODEX_HOME": str(self.home / ".codex"), "CARGO_BUILD_JOBS": "1", "CLIPPY_JOBS": "1",
                "RUST_TEST_THREADS": "1", "CARGO_NET_OFFLINE": "true", "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
            }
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
                for directory in (output, output / "home", output / "tmp", cargo_home):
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

    def app(self, workspace, deadline, tick, intervene):
        argv = [CODEX, "app-server", "--listen", "stdio://", "--disable", "multi_agent",
                "--disable", "multi_agent_v2", *self.settings_args(workspace)]
        return AppServer(self.worker, argv, workspace, deadline, tick, intervene)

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
                issue = self.github.issue(record["issue"])
                if (issue.get("state") != "open" or LABEL not in {label["name"] for label in issue["labels"]}
                        or revision(issue) != record["approved"]["revision"]):
                    raise AttemptError("GitHub withdrew approval or changed requirements", "awaiting")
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

    def run_attempt(self, record, retry, authorization):
        begin = time.monotonic()
        usage = self.usage()
        approved = record["approved"]
        evidence = None
        try:
            evidence = self.evidence_dir(record, create=True)
            issue, dependencies = authorization
            self.storage()
            atomic(evidence / "requirements.json", json_bytes({
                "url": issue["html_url"], "title": issue["title"], "body": issue.get("body") or "",
                "approval": approved, "dependencies": dependencies,
            }))
            self.ledger.update(record, dependencies=dependencies)
            workspace = Path(record["workspace"])
            if not retry:
                self.git(self.canonical, "worktree", "add", "-b", record["branch"], str(workspace),
                         record["base"])
            self.verify_workspace(record)
            if retry and not record["thread"]:
                raise AttemptError("No durable Codex thread. Inspect interrupted thread creation manually.",
                                   "awaiting")
            instructions = private_read(Path("/etc/holy-hs5/engineering-instructions.txt"), 0, 256000)
            self.storage()
            atomic(evidence / "instructions.txt", instructions)
            self.launchers()
            _, launch_dependencies = self.authorized(approved, record["base"], record)
            if launch_dependencies != dependencies:
                raise AttemptError("Accepted prerequisite evidence changed before launch", "awaiting")
            tick = self.monitored(record)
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
                    f"Implement only the owner-approved Borrowser issue {issue['html_url']}. "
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
            if candidate["source_tree"] == record["base_tree"]:
                raise AttemptError("Codex completed without candidate source changes")
            digests = {}
            self.storage()
            for name in ("candidate", "staged", "unstaged"):
                data = exported[f"{name}_patch"].encode("utf-8", "surrogateescape")
                atomic(evidence / f"{name}.patch", data)
                digests[name] = sha(data)
            self.ledger.update(record, captured_source=candidate, captured_patch_sha256=digests)
            results = []
            with self.qualification_workspace(record, candidate, remaining) as (source, qualifier, verify_inputs,
                                                                                 dependency_lock):
                sandbox = [CODEX, "sandbox", "--include-managed-config", "-P", "holy-qualification",
                           *self.settings_args(source), "--"]
                if dependency_lock:
                    for tool in ("cargo", "rustc"):
                        _, version = qualifier.run([*sandbox, RUST / tool, "--version"], source,
                                                   timeout=remaining(), tick=tick)
                        if not any(line.startswith(f"{tool} 1.92.0 ".encode()) for line in version.splitlines()):
                            raise AttemptError(f"Incorrect pinned qualification {tool} version", "awaiting")
                for index, command in enumerate(approved["commands"], start=1):
                    self.ledger.update(record, command_index=index, qualification=results)
                    program = RUST / "cargo" if command[0] == "cargo" else Path("/usr/bin") / command[0]
                    argv = [*sandbox, program, *command[1:]]
                    started = time.monotonic()
                    status, output = qualifier.run(argv, source, timeout=max(0, deadline - started),
                                                   check=False, tick=tick)
                    log_name = f"qualification-{index}.log"
                    self.storage()
                    atomic(evidence / log_name, output)
                    results.append({"argv": command, "status": status, "log": log_name,
                                    "sha256": sha(output), "seconds": time.monotonic() - started,
                                    "source_tree": candidate["source_tree"]})
                    self.ledger.update(record, qualification=results)
                    verify_inputs()
                    if status:
                        raise AttemptError(f"Qualification command {index} failed with status {status}", "failed")
            if self.snapshot(record, timeout=remaining(), tick=tick) != candidate:
                raise AttemptError("Original candidate changed after reconstruction", "blocked", True)
            inventory = [entry.split("\t", 2) for entry in exported["numstat"].split("\0") if entry]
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
        except (AttemptError, OSError, ValueError, KeyError, TypeError) as error:
            if not isinstance(error, AttemptError):
                error = AttemptError(f"Execution infrastructure error ({type(error).__name__})",
                                     "blocked", True)
            self.record_error(record, error)
            if error.systemic:
                raise error

    def record_error(self, record, error):
        ended = time.time()
        stage = record.get("status")
        if stage == "stopping":
            stage = "running"
        changes = {"status": error.status, "reason": str(error), "ended": ended, "retry_at": error.retry_at}
        if stage in ("running", "qualifying"):
            key = "implementation_left" if stage == "running" else "qualification_left"
            changes[key] = max(0, record[key] - max(0, ended - record["phase_started"]))
        if self.members():
            raise AttemptError("Engineering descendant still present. Service must stop.", "interrupted", True)
        self.ledger.update(record, **changes)

    def merged_pr(self, pull):
        pr, _ = self.github.get(f"/pulls/{pull}")
        merge = pr.get("merge_commit_sha") or ""
        head = (pr.get("head") or {}).get("sha") or ""
        target = pr.get("base") or {}
        if (pr.get("number") != pull or pr.get("merged") is not True or target.get("ref") != "master"
                or (target.get("repo") or {}).get("full_name") != REPO
                or not OID.fullmatch(merge) or not OID.fullmatch(head)):
            return None
        return merge, head

    def commit_tree(self, commit):
        data, _ = self.github.get(f"/commits/{commit}")
        tree = data["commit"]["tree"]["sha"]
        if data.get("sha") != commit or not OID.fullmatch(tree):
            raise AttemptError("Unexpected PR head commit identity", systemic=True)
        return tree

    def accept_reviewed(self, number, record, base):
        for event in self.github.pages(f"/issues/{number}/timeline"):
            pull = pull_number(event)
            if pull is None:
                continue
            merged = self.merged_pr(pull)
            if merged is None:
                continue
            merge, head = merged
            if git(self.worker, self.canonical, "merge-base", "--is-ancestor", merge, base,
                   check=False)[0] or self.commit_tree(head) != record["source"]["source_tree"]:
                continue
            self.ledger.finish_review(record, status="accepted", accepted_pr=pull, integration_commit=merge)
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
                    or not any(pull_number(event) == pull for event in
                               self.github.pages(f"/issues/{number}/timeline"))):
                raise AttemptError("Superseding PR must be linked to the completed issue")
            merged = self.merged_pr(pull)
            if merged is None:
                raise AttemptError("Superseding PR must be merged into Borrowser master")
            merge, head = merged
            master, _ = self.github.get("/commits/master")
            tip = master.get("sha") or ""
            if not OID.fullmatch(tip):
                raise AttemptError("Invalid Borrowser master identity", systemic=True)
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

    def poll(self):
        with self.ledger.transaction() as state:
            if (state["paused"] or state["manual"] or state["hold"]
                    or state.get("backoff_until", 0) > time.time()):
                return
            histories = state["attempts"]
            approvals = state["approvals"]
        self.health()
        pending = [history[-1] for history in histories.values() if history[-1]["status"] == "review-ready"]
        ready_to_check = []
        for candidate in pending:
            issue = self.github.issue(candidate["issue"])
            if issue.get("state") == "closed" and issue.get("state_reason") == "completed":
                ready_to_check.append(candidate)
        baseline = self.baseline() if ready_to_check else None
        for candidate in ready_to_check:
            self.accept_reviewed(candidate["issue"], candidate, baseline[0])
        if sum(candidate["status"] == "review-ready" for candidate in pending) >= self.config["backlog"]:
            return

        def selectable(key):
            latest = histories.get(key)
            return not latest or (latest[-1].get("retry_requested") and latest[-1]["status"] in RETRIABLE)

        available = {int(key) for key in approvals if selectable(key)}
        if not available:
            return
        picks = sorted({item["number"] for item in self.github.pages(
            f"/issues?state=open&labels={LABEL}") if "pull_request" not in item} & available)
        queue = {str(number): "discovered" for number in picks}
        if not picks:
            with self.ledger.transaction(write=True) as state:
                state["queue"] = queue
            return
        base, tree = baseline or self.baseline()
        for number in picks:
            key = str(number)
            previous = (histories.get(key) or [None])[-1]
            retry = bool(previous and previous.get("retry_requested") and previous["status"] in RETRIABLE)
            if previous and not retry:
                queue[key] = previous["status"]
                continue
            approved = approvals[key]
            if retry and previous["approved"] != approved:
                queue[key] = "Retry requires the original approved revision and qualification plan"
                continue
            issue_base, issue_tree = (previous["base"], previous["base_tree"]) if retry else (base, tree)
            if retry and git(self.worker, self.canonical, "merge-base", "--is-ancestor", issue_base,
                             base, check=False)[0]:
                queue[key] = "Retained base is no longer reachable from Borrowser master"
                continue
            try:
                authorization = self.authorized(approved, issue_base, previous if retry else None)
                duration = (previous["implementation_left"] + previous["qualification_left"] if retry
                            else self.config["implementation_seconds"] + self.config["qualification_seconds"])
                # Only reserve monitoring that can fall in the current one-hour quota window.
                interval = max(60, self.config["poll_seconds"])
                window = self.github.reset - time.time()
                active_checks = 1 + int(min(duration, window if window > 0 else 3600) // interval)
                self.github.reserve(12 + 6 * len(approved["prerequisites"]) + active_checks)
            except AttemptError as error:
                if error.systemic:
                    raise
                queue[key] = str(error)
                continue
            queue[key] = "eligible"
            self.health()
            with self.ledger.transaction(write=True) as state:
                state["queue"] = queue
                if (state["paused"] or state["manual"] or state["hold"]
                        or state["approvals"].get(key) != approved or STOP):
                    return
                if any(history[-1]["status"] in ACTIVE for history in state["attempts"].values()):
                    raise AttemptError("Unreconciled execution record", systemic=True)
                history = state["attempts"].setdefault(key, [])
                if history and (not retry or not history[-1].pop("retry_requested", False)):
                    return
                attempt_id = f"{number}-{len(history)+1}-{secrets.token_hex(4)}"
                branch = previous["branch"] if retry else f"feat/{number}-{approved['slug']}"
                workspace = previous["workspace"] if retry else str(self.workspace / f"issue-{number}")
                if not retry and os.path.lexists(workspace):
                    state["queue"][key] = "Unregistered issue workspace exists"
                    return
                record = {
                    "issue": number, "id": attempt_id, "number": len(history)+1, "status": "creating",
                    "base": issue_base, "base_tree": issue_tree, "approved": approved, "branch": branch,
                    "workspace": workspace, "thread": previous["thread"] if retry else None,
                    "started": time.time(), "qualification": [],
                    "implementation_left": previous["implementation_left"] if retry else self.config["implementation_seconds"],
                    "qualification_left": previous["qualification_left"] if retry else self.config["qualification_seconds"],
                }
                history.append(record)
            self.run_attempt(record, retry, authorization)
            return
        with self.ledger.transaction(write=True) as state:
            state["queue"] = queue

    def recover(self):
        if self.members() or self.other_work():
            raise AttemptError("Previous workload remains in the supervised cgroup", systemic=True)
        with self.ledger.transaction() as state:
            records = [history[-1] for history in state["attempts"].values()
                       if history[-1]["status"] in ACTIVE]
        for record in records:
            reason = "Service interrupted. Inspect retained workspace and exact thread before retry."
            try:
                self.verify_workspace(record)
                self.github.issue(record["issue"])
                if not record["thread"]:
                    reason = "Interrupted before durable thread capture. Inspect workspace and saved sessions."
                else:
                    # Opening a thread sends no model turn. Only an explicit retry can start one.
                    server = self.app(Path(record["workspace"]), time.monotonic() + 20,
                                      lambda: None, lambda error: None)
                    try:
                        server.open(record["thread"], lambda _: None)
                    finally:
                        server.close()
            except (AttemptError, OSError, ValueError, KeyError):
                reason += " Workspace, GitHub or Codex reconciliation needs operator attention."
            self.record_error(record, AttemptError(reason, "interrupted"))

    def run(self):
        self.scope = self.in_slice()
        if self.scope.name != UNIT or self.members():
            raise AttemptError("Dispatcher is not the sole process in its systemd unit", systemic=True)
        with execution_lock():
            self.launchers()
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


def pull_number(event):
    linked = (event.get("source") or {}).get("issue") or {}
    url = (linked.get("pull_request") or {}).get("url", "")
    match = re.fullmatch(rf"https://api.github.com/repos/{REPO}/pulls/(\d+)", url)
    return int(match[1]) if match else None


def show(host, args):
    if args.action == "revision":
        issue = host.github.issue(args.issue)
        print(json_bytes({"issue": args.issue, "revision": revision(issue),
                          "title": issue["title"], "body": issue.get("body") or ""}).decode(), end="")
        return
    with host.ledger.transaction() as state:
        if args.action == "status":
            data = json_bytes(state)
        else:
            record = state["attempts"][str(args.issue)][args.attempt-1]
            review_files = {"review.json", "candidate.patch", "staged.patch", "unstaged.patch"}
            if (args.action == "packet" or args.file in review_files) and record["status"] not in REVIEW_PACKET_STATES:
                raise AttemptError("This attempt is not review-ready")
            if args.file not in review_files | {"requirements.json", "instructions.txt"} and not re.fullmatch(
                    r"qualification-[1-9]\d*[.]log", args.file):
                raise AttemptError("Unknown evidence file")
    if args.action != "status":
        data = private_read(host.evidence_dir(record) / args.file, AUTHORITY_UID)
    sys.stdout.buffer.write(data)


def control(host, args):
    host.in_slice()
    action = args.action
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
    if action == "approve":
        raw = sys.stdin.buffer.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise AttemptError("Approval record exceeds input limit")
        approved = approval(json.loads(raw))
        with host.ledger.transaction() as state:
            expected = (state["generation"], state["approvals"].get(str(approved["issue"])))
        issue = host.github.issue(approved["issue"])
        if revision(issue) != approved["revision"] or issue["state"] != "open":
            raise AttemptError("Approval revision differs from the open issue")
    elif action == "manual-begin":
        with host.ledger.transaction() as state:
            history = state["attempts"].get(str(args.issue)) or []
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
                if (record["status"] not in RETRIABLE or not record["thread"]
                        or len(history) > host.config["retries"] or record["implementation_left"] <= 0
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
    ])
    parser.add_argument("issue", type=int, nargs="?")
    parser.add_argument("attempt", type=int, nargs="?", default=1)
    parser.add_argument("file", nargs="?", default="review.json")
    parser.add_argument("--reason")
    parser.add_argument("--merged-pr", type=int)
    if len(sys.argv) > 1 and sys.argv[1] == "snapshot":
        if os.getuid() == 0:
            sys.exit("Snapshot must run as the engineering account")
        os.environ["HOLY_HS5_EXPORT"] = sys.argv[4]
        try:
            sys.stdout.buffer.write(json_bytes(source_snapshot(Path.cwd(), sys.argv[2], json.loads(sys.argv[3]))))
        except (AttemptError, OSError, ValueError) as error:
            sys.exit(f"Source snapshot failure ({type(error).__name__})")
        return
    args = parser.parse_args()
    if os.getuid() != 0:
        parser.error("Use the pinned administrator SSH login")
    if args.action in ("revision", "withdraw", "cancel", "retry", "packet", "evidence", "dispose", "manual-begin"):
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
        elif args.action in ("revision", "status", "packet", "evidence"):
            show(host, args)
        else:
            control(host, args)
    except (AttemptError, OSError, ValueError, KeyError, IndexError) as error:
        sys.exit(str(error) if isinstance(error, AttemptError) else
                 f"HS5 could not complete the operation ({type(error).__name__})")


def request_stop(*_):
    global STOP
    STOP = True


if __name__ == "__main__":
    main()
