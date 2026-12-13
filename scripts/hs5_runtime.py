"""Process, pinned Codex protocol, and Git source evidence for HS5."""
import hashlib
import errno
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import tempfile
import time


GIT = "/usr/bin/git"
LINE_LIMIT = 4 * 1024 * 1024
EVIDENCE_LIMIT = 64 * 1024 * 1024
INTERVENTIONS = {
    "item/commandExecution/requestApproval": "Command approval",
    "item/fileChange/requestApproval": "File change approval",
    "item/permissions/requestApproval": "Permission escalation",
    "item/tool/requestUserInput": "User input",
    "applyPatchApproval": "File change approval",
    "execCommandApproval": "Command approval",
    "mcpServer/elicitation/request": "MCP user input",
    "account/chatgptAuthTokens/refresh": "ChatGPT authentication",
}
THREAD_ID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")


class AttemptError(Exception):
    def __init__(self, reason, status="blocked", systemic=False, retry_at=0):
        super().__init__(reason)
        self.status = status
        self.systemic = systemic
        self.retry_at = retry_at
        self.request_context = None


def sha(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(data):
    return (json.dumps(data, sort_keys=True, ensure_ascii=True) + "\n").encode()


def terminate(process, members=lambda: (), grace=3):
    """Stop our subprocess and all remaining unit processes, including new groups."""
    def send(signum):
        if process.poll() is None:
            try:
                os.killpg(process.pid, signum)
            except ProcessLookupError:
                pass
        for pid in members():
            try:
                with os.fdopen(os.pidfd_open(pid), "rb") as pidfd:
                    if pid in members():
                        signal.pidfd_send_signal(pidfd.fileno(), signum)
            except ProcessLookupError:
                pass

    for signum in (signal.SIGTERM, signal.SIGKILL):
        send(signum)
        deadline = time.monotonic() + grace
        while time.monotonic() < deadline:
            if process.poll() is not None and not members():
                # On Linux unit membership also covers descendants which create a session.
                return
            time.sleep(0.05)
    raise AttemptError("Engineering processes remain in the service cgroup", "interrupted", True)


class Runner:
    def __init__(self, env, uid=None, gid=None, members=lambda: ()):
        self.env = env
        self.identity = {} if uid is None else dict(user=uid, group=gid, extra_groups=[])
        self.members = members

    def start(self, argv, cwd, **options):
        return subprocess.Popen(
            argv, cwd=cwd, env=self.env, close_fds=True, start_new_session=True,
            **self.identity, **options,
        )

    def run(self, argv, cwd, *, input_data=None, timeout=60, check=True, limit=EVIDENCE_LIMIT,
            tick=lambda: None, merge_stderr=True):
        deadline = time.monotonic() + timeout
        # An anonymous file avoids a pipe deadlock before we begin collecting stdout.
        with tempfile.TemporaryFile() as data:
            if input_data is not None:
                data.write(input_data)
                data.seek(0)
            process = self.start(argv, cwd, stdin=data if input_data is not None else subprocess.DEVNULL,
                                 stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT if merge_stderr else subprocess.DEVNULL,
                                 bufsize=0)
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    output = bytearray()
                    while selector.get_map() or process.poll() is None:
                        tick()
                        if time.monotonic() >= deadline:
                            raise AttemptError(f"Timed out running {Path(argv[0]).name}",
                                               "interrupted")
                        for key, _ in selector.select(0.1):
                            chunk = os.read(key.fd, 65536)
                            output.extend(chunk)
                            if not chunk:
                                selector.unregister(key.fileobj)
                            if len(output) > limit:
                                raise AttemptError(f"{Path(argv[0]).name} exceeded output limit")
                    status = process.wait()
                    if self.members():
                        raise AttemptError("Command left engineering processes running",
                                           "interrupted", True)
                    if status and check:
                        raise AttemptError(f"{Path(argv[0]).name} exited with status {status}")
                    return status, bytes(output)
            finally:
                try:
                    terminate(process, self.members)
                finally:
                    process.stdout.close()


class AppServer:
    def __init__(self, runner, argv, workspace, deadline, tick, intervention, account=True):
        self.runner = runner
        self.workspace = workspace
        self.deadline = deadline
        self.tick = tick
        self.intervention = intervention
        self.account = account
        self.buffer = bytearray()
        self.requests = 0
        self.thread = None
        self.turn = None
        self.reset = 0
        self.process = runner.start(argv, workspace, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, bufsize=0)

    def send(self, message):
        view = memoryview(json_bytes(message))
        if len(view) > LINE_LIMIT:
            raise AttemptError("Codex request exceeds protocol limit")
        fd = self.process.stdin.fileno()
        os.set_blocking(fd, False)
        with selectors.DefaultSelector() as selector:
            selector.register(fd, selectors.EVENT_WRITE)
            while view:
                self.check_time()
                if selector.select(0.1):
                    try:
                        view = view[os.write(fd, view):]
                    except BlockingIOError:
                        continue
                    except BrokenPipeError as error:
                        raise AttemptError("Codex stdin closed unexpectedly",
                                           "interrupted", True) from error

    def check_time(self):
        if time.monotonic() >= self.deadline:
            raise AttemptError("Implementation deadline expired", "interrupted")
        self.tick()
        if time.monotonic() >= self.deadline:
            raise AttemptError("Implementation deadline expired", "interrupted")

    def read(self):
        self.check_time()
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdout, selectors.EVENT_READ)
            while b"\n" not in self.buffer:
                self.check_time()
                if selector.select(0.1):
                    chunk = os.read(self.process.stdout.fileno(), 65536)
                    if not chunk:
                        raise AttemptError("Codex stdout closed unexpectedly", "interrupted", True)
                    self.buffer.extend(chunk)
                    if len(self.buffer) > LINE_LIMIT:
                        raise AttemptError("Codex protocol message exceeds limit", "blocked", True)
        line, _, self.buffer = self.buffer.partition(b"\n")
        try:
            message = json.loads(line)
            if not isinstance(message, dict):
                raise ValueError("RPC message must be an object")
        except (ValueError, RecursionError) as error:
            raise AttemptError("Malformed Codex protocol message", "blocked", True) from error
        return message

    def error(self, data):
        data = data if isinstance(data, dict) else {}
        kind = data.get("codexErrorInfo")
        codes = kind.values() if isinstance(kind, dict) else ()
        status_codes = {item.get("httpStatusCode") for item in codes if isinstance(item, dict)}
        if kind == "unauthorized" or status_codes & {401, 403}:
            return AttemptError("ChatGPT sign-in needs operator attention", "awaiting", True)
        if kind in ("usageLimitExceeded", "rateLimitExceeded") or 429 in status_codes:
            return AttemptError("ChatGPT allowance or rate limit reached", "awaiting", True,
                                self.reset or int(time.time()) + 1800)
        if kind == "sandboxError":
            return AttemptError("Codex sandbox failed", "blocked", True)
        return AttemptError("Codex returned a failed turn or protocol response", "blocked")

    def event(self, message, interrupting=False):
        method = message.get("method")
        params = message.get("params")
        if not isinstance(method, str) or not isinstance(params, dict):
            raise AttemptError("Unexpected Codex message envelope", "blocked", True)
        if "id" in message:
            if interrupting:
                return
            label = INTERVENTIONS.get(method, "Unsupported server request")
            # No reply can grant permissions. Stop this turn even if it later reports success.
            issue = AttemptError(f"{label} ({method[:100]})", "awaiting",
                                 method.startswith("account/") or method not in INTERVENTIONS)
            # Correlate with the private session transcript without persisting command
            # arguments or free-form reason text, which can contain secrets.
            issue.request_context = {"method": method[:100], "thread": self.thread}
            for key in ("turnId", "itemId", "approvalId"):
                value = params.get(key)
                if isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9._:-]{1,128}", value):
                    issue.request_context[key] = value
            command = params.get("command")
            if isinstance(command, str) and command.strip():
                executable = command.split()[0].rsplit("/", 1)[-1]
                if re.fullmatch(r"[a-zA-Z0-9_.-]{1,40}", executable):
                    issue.request_context["command_program"] = executable
            permissions = params.get("permissions")
            if isinstance(permissions, dict):
                issue.request_context["requested_scopes"] = sorted(
                    set(permissions) & {"network", "fileSystem", "file_system"})
            try:
                self.intervention(issue)
            finally:
                self.interrupt(params.get("turnId"))
            raise issue
        if method == "account/updated" and self.account and "authMode" in params:
            if params["authMode"] not in ("chatgpt", "chatgptAuthTokens"):
                raise AttemptError("ChatGPT sign-in needs operator attention", "awaiting", True)
        elif method == "account/rateLimits/updated":
            rate = params.get("rateLimits") or {}
            windows = (rate.get("primary"), rate.get("secondary"))
            self.reset = max((w.get("resetsAt") for w in windows if isinstance(w, dict)
                              and isinstance(w.get("resetsAt"), int)
                              and isinstance(w.get("usedPercent"), (int, float))
                              and w["usedPercent"] >= 100), default=0)
        elif method == "error" and not params.get("willRetry") and not interrupting:
            raise self.error(params.get("error"))
        elif method == "turn/completed":
            turn = params.get("turn")
            if (not self.turn or params.get("threadId") != self.thread or
                    not isinstance(turn, dict) or turn.get("id") != self.turn):
                raise AttemptError("Unexpected Codex turn completion", "blocked", True)
            return turn
        return None

    def begin(self, method, params):
        self.requests += 1
        self.send({"id": self.requests, "method": method, "params": params})
        return self.requests

    def call(self, method, params):
        request_id = self.begin(method, params)
        while True:
            message = self.read()
            if "method" in message:
                self.event(message)
                continue
            if type(message.get("id")) is not int or message["id"] != request_id:
                raise AttemptError("Unexpected Codex response ID", "blocked", True)
            if "error" in message:
                error = message["error"]
                raise self.error(error.get("data") if isinstance(error, dict) else None)
            if not isinstance(message.get("result"), dict):
                raise AttemptError("Missing Codex protocol result", "blocked", True)
            return message["result"]

    def open(self, previous, save_thread):
        self.call("initialize", {"clientInfo": {"name": "holy-hs5", "version": "1"}})
        self.send({"method": "initialized"})
        if self.account:
            result = self.call("account/read", {"refreshToken": False})
            account = result.get("account")
            if not isinstance(account, dict) or account.get("type") != "chatgpt":
                raise AttemptError("ChatGPT sign-in is unavailable", "awaiting", True)
        settings = {"cwd": str(self.workspace), "approvalPolicy": "on-request",
                    "approvalsReviewer": "user"}
        if previous:
            settings["threadId"] = previous
        result = self.call("thread/resume" if previous else "thread/start", settings)
        self.thread = result.get("thread", {}).get("id")
        profile = result.get("activePermissionProfile") or {}
        if (not isinstance(self.thread, str) or not THREAD_ID.fullmatch(self.thread)
                or (previous and self.thread != previous) or profile.get("id") != "holy-development"
                or result.get("approvalPolicy") != "on-request"
                or result.get("approvalsReviewer") != "user"
                or result.get("cwd") != str(self.workspace)):
            raise AttemptError("Unexpected Codex thread or effective permission policy", "blocked", True)
        save_thread(self.thread)

    def implement(self, prompt):
        started = self.call("turn/start", {"threadId": self.thread,
                            "input": [{"type": "text", "text": prompt, "text_elements": []}]})
        self.turn = started.get("turn", {}).get("id")
        if not isinstance(self.turn, str) or not self.turn:
            raise AttemptError("Codex did not return a turn ID", "blocked", True)
        summary = ""
        while True:
            self.check_time()
            message = self.read()
            turn = self.event(message)
            if turn is not None:
                if turn.get("status") != "completed" or turn.get("error"):
                    raise self.error(turn.get("error"))
                return summary
            if message.get("method") == "item/completed":
                params = message["params"]
                item = params.get("item") or {}
                if (params.get("threadId") == self.thread and params.get("turnId") == self.turn
                        and item.get("type") == "agentMessage" and isinstance(item.get("text"), str)):
                    summary = item["text"][:16000]

    def interrupt(self, pending_turn=None):
        target = self.turn or pending_turn
        if self.thread and isinstance(target, str):
            # Termination is enforced by close even if the request cannot be delivered.
            old_deadline, old_tick = self.deadline, self.tick
            self.deadline, self.tick = time.monotonic() + 2, lambda: None
            try:
                self.begin("turn/interrupt", {"threadId": self.thread, "turnId": target})
            except AttemptError:
                pass
            finally:
                self.deadline, self.tick = old_deadline, old_tick

    def finish(self):
        self.process.stdin.close()
        self.deadline = min(self.deadline, time.monotonic() + 5)
        while True:
            try:
                message = self.read()
            except AttemptError as error:
                if str(error) != "Codex stdout closed unexpectedly" or self.buffer:
                    raise
                break
            if self.event(message) is not None:
                raise AttemptError("Duplicate Codex completion", systemic=True)
        try:
            if self.process.wait(timeout=2):
                raise AttemptError("Codex exited unsuccessfully after the turn", systemic=True)
        except subprocess.TimeoutExpired as error:
            raise AttemptError("Codex did not exit after a completed turn", systemic=True) from error

    def close(self):
        try:
            self.process.stdin.close()
            try:
                self.process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
            terminate(self.process, self.runner.members)
        finally:
            self.process.stdout.close()


def git(runner, cwd, *args, **kwargs):
    return runner.run([GIT, "--no-optional-locks", "-c", "core.hooksPath=/dev/null",
                       "-c", "core.fsmonitor=false", "-c", "core.quotePath=true", *args],
                      cwd, merge_stderr=False, **kwargs)


def git_text(runner, cwd, *args, **kwargs):
    return git(runner, cwd, *args, **kwargs)[1].decode().strip()


def source_snapshot(workspace, base, extra):
    """Run only as holy-engineer. Read source bytes without filters or symlink traversal."""
    runner = Runner(os.environ)
    status = lambda *args, **kwargs: git(runner, workspace, *args, **kwargs)
    text = lambda *args: git_text(runner, workspace, *args)
    files = set(status("ls-files", "-z", "--cached", "--others", "--exclude-standard")[1].split(b"\0"))
    files.discard(b"")
    files.update(os.fsencode(name) for name in extra)
    known = {}
    for line in status("ls-files", "--stage", "-z")[1].split(b"\0"):
        if not line:
            continue
        meta, name = line.split(b"\t", 1)
        mode, blob, stage = meta.split()
        if stage != b"0" or mode == b"160000":
            raise AttemptError("Unmerged files and submodules cannot be exported")
        known[name] = blob
    staged = text("write-tree")
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary:
        env = os.environ | {"GIT_INDEX_FILE": f"{temporary}/index"}
        index = Runner(env)
        index_git = lambda *args, **kwargs: git(index, workspace, *args, **kwargs)
        index_git("read-tree", "--empty")
        entries = bytearray()
        available = EVIDENCE_LIMIT
        for name in sorted(files):
            parts = name.split(b"/")
            if any(part in (b"", b".", b"..", b".git") for part in parts):
                raise AttemptError("Unsafe source path")
            fd = os.open(workspace, os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                for part in parts[:-1]:
                    child = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    os.close(fd)
                    fd = child
                entry = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
                if stat.S_ISLNK(entry.st_mode):
                    mode = b"120000"
                    data = os.readlink(parts[-1], dir_fd=fd)
                elif stat.S_ISREG(entry.st_mode):
                    mode = b"100755" if entry.st_mode & stat.S_IXUSR else b"100644"
                    with os.fdopen(os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                           dir_fd=fd), "rb") as stream:
                        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                            raise AttemptError("Source file changed type")
                        data = stream.read(available + 1)
                elif stat.S_ISDIR(entry.st_mode) and name in known:
                    continue
                else:
                    raise AttemptError("Source contains a special file or nested repository")
            except OSError as error:
                if error.errno not in (errno.ENOENT, errno.ENOTDIR):
                    raise
                if os.fsdecode(name) in extra:
                    raise AttemptError("Approved ignored input is missing")
                continue
            finally:
                os.close(fd)
            available -= len(data)
            if available < 0:
                raise AttemptError("Source exceeds evidence export limit")
            blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False).hexdigest().encode()
            if blob != known.get(name):
                written = status("hash-object", "-w", "--no-filters", "--stdin", input_data=data)[1].strip()
                if blob != written:
                    raise AttemptError("Git returned a different raw source object")
            entries.extend(mode + b" " + blob + b"\t" + name + b"\0")
        index_git("update-index", "-z", "--index-info", input_data=entries)
        tree = index_git("write-tree")[1].strip().decode()
        result = {"source_tree": tree, "index_tree": staged}
        if os.environ.get("HOLY_HS5_EXPORT") == "1":
            options = ("--binary", "--full-index", "--no-ext-diff", "--no-textconv", "--no-renames",
                       "--src-prefix=a/", "--dst-prefix=b/")
            for key, old, new in (("candidate", base, tree), ("staged", base, staged),
                                  ("unstaged", staged, tree)):
                patch = status("diff", *options, old, new)[1]
                index_git("read-tree", old)
                if patch:
                    index_git("apply", "--cached", "--binary", "--whitespace=nowarn", "-",
                              input_data=patch)
                reconstructed = index_git("write-tree")[1].strip().decode()
                if reconstructed != new:
                    raise AttemptError(f"Cannot reconstruct {key} source tree")
                result[f"{key}_patch"] = patch.decode("utf-8", "surrogateescape")
            result["numstat"] = status("diff", "--numstat", "-z", "--no-renames", base, tree)[1].decode(
                "utf-8", "surrogateescape")
        return result


def materialize_tree(runner, original, tree, destination, timeout):
    """Export raw tracked blobs to a clean directory, with no Git metadata or filters."""
    names = git(runner, original, "ls-tree", "-rz", tree, timeout=timeout())[1]
    entries = []
    for entry in names.split(b"\0"):
        if not entry:
            continue
        meta, name = entry.split(b"\t", 1)
        mode, kind, oid = meta.split()
        parts = name.split(b"/")
        if (kind != b"blob" or mode not in (b"100644", b"100755", b"120000")
                or not re.fullmatch(rb"[0-9a-f]{40}", oid)
                or any(part.lower() in (b"", b".", b"..", b".git") for part in parts)):
            raise AttemptError("Unsupported entry in qualification source")
        if len(parts) >= 2 and parts[-2] == b".cargo" and parts[-1] in (b"config", b"config.toml"):
            raise AttemptError("Source Cargo configuration requires separate operator qualification")
        entries.append((mode, oid, os.fsdecode(name)))

    # Read as the engineer. Recompute each blob ID before the collector writes it.
    blobs = git(runner, original, "cat-file", "--batch",
                input_data=b"".join(oid + b"\n" for _, oid, _ in entries),
                timeout=timeout(), limit=EVIDENCE_LIMIT + len(entries) * 100)[1]
    offset = 0
    links = []
    for mode, oid, name in entries:
        end = blobs.index(b"\n", offset)
        actual, kind, length = blobs[offset:end].split()
        size = int(length)
        data = blobs[end + 1:end + 1 + size]
        offset = end + 2 + size
        digest = hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False)
        if (actual != oid or kind != b"blob" or len(data) != size
                or digest.hexdigest().encode() != oid or blobs[offset-1:offset] != b"\n"):
            raise AttemptError("Qualification source blob does not match the captured Git tree")
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        if mode == b"120000":
            links.append((path, os.fsdecode(data)))
        else:
            with path.open("xb") as stream:
                stream.write(data)
            path.chmod(0o555 if mode == b"100755" else 0o444)
    if offset != len(blobs):
        raise AttemptError("Unexpected data following qualification source blobs")
    for path, target in links:
        if os.path.isabs(target):
            raise AttemptError(f"Absolute symlink in qualification source: {path.relative_to(destination)}")
        path.symlink_to(target)
    for path, _ in links:
        try:
            target = path.resolve(strict=True)
        except (OSError, RuntimeError) as error:
            raise AttemptError(f"Unresolved qualification symlink: {path.relative_to(destination)}") from error
        if not target.is_relative_to(destination) or not target.is_file():
            raise AttemptError(f"Qualification symlink is outside captured files: {path.relative_to(destination)}")
    for directory, _, _ in os.walk(destination, followlinks=False):
        # The coordinator owns these directories. The engineering UID can only traverse them.
        Path(directory).chmod(0o755)
    return entries


def verify_materialized(destination, entries):
    """Verify all bytes and types, including unexpected ignored filesystem entries."""
    expected = {name: (mode, oid) for mode, oid, name in entries}
    directories = {parent for name in expected for parent in Path(name).parents}
    for path in destination.rglob("*"):
        entry = path.lstat()
        if stat.S_ISDIR(entry.st_mode):
            if path.relative_to(destination) not in directories:
                raise AttemptError("Unexpected qualification source directory", systemic=True)
            continue
        name = str(path.relative_to(destination))
        if stat.S_ISLNK(entry.st_mode):
            mode, data = b"120000", os.fsencode(os.readlink(path))
        elif stat.S_ISREG(entry.st_mode):
            if entry.st_size > EVIDENCE_LIMIT:
                raise AttemptError("Qualification source grew beyond its export limit", systemic=True)
            mode = b"100755" if entry.st_mode & stat.S_IXUSR else b"100644"
            data = path.read_bytes()
        else:
            raise AttemptError("Unexpected file type in qualifying source", systemic=True)
        blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False)
        if expected.pop(name, None) != (mode, blob.hexdigest().encode()):
            raise AttemptError("Candidate source changed during qualification", systemic=True)
    if expected:
        raise AttemptError("Candidate source changed during qualification", systemic=True)
