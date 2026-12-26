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
STANDARD_TIER = "default"
CODEX_STANDARD_SPEED_ARGS = ("-c", f"service_tier={STANDARD_TIER}",
                             "-c", "features.fast_mode=false", "-c", "features.ultrafast_mode=false")


def codex_specialist_args(enabled):
    value = str(enabled).lower()
    return ["-c", f"features.multi_agent={value}",
            "-c", f"features.multi_agent_v2={{enabled={value},expose_spawn_agent_model_overrides=false,"
                  "expose_spawn_agent_service_tier=false}",
            "-c", f"agents.enabled={value}"]


LINE_LIMIT = 4 * 1024 * 1024
EVIDENCE_LIMIT = 64 * 1024 * 1024
MIB = 1024 * 1024
METADATA_BYTES = 8 * MIB
BOUNDED_LIST = 2 * MIB
BOUNDED_BLOB = 4 * MIB
BOUNDED_PROCESS = 256 * MIB
# A snapshot process, one Git child and the coordinator's bounded buffers.
BOUNDED_PUBLICATION = 2 * BOUNDED_PROCESS + 2 * EVIDENCE_LIMIT
COORDINATION_MEMORY = 8 * METADATA_BYTES
WORKLOAD_CLASSES = {"agent", "qualification", "git"}
REFERENCE_DOMAINS = ("www.w3.org", "drafts.csswg.org", "whatwg.org", "rfc-editor.org",
                     "datatracker.ietf.org", "tc39.es", "ecma-international.org",
                     "doc.rust-lang.org", "docs.rs", "unicode.org")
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
    def __init__(self, reason, status="blocked", systemic=False, retry_at=0, *, classification=None):
        super().__init__(reason)
        self.status = status
        self.systemic = systemic
        self.retry_at = retry_at
        self.request_context = None
        self.native_terminal = False
        self.classification = classification
        self.native_error = None


class CheckpointIntegrityError(AttemptError):
    """Protected evidence contradicts its recorded identity or submission."""
    def __init__(self, reason):
        super().__init__(reason, classification="integrity")


class BoundedLimit(AttemptError):
    """The operation can be retried under the intensive Git policy."""


class ResourceWait(Exception):
    """A scheduling outcome independent of execution and GitHub retries."""

    def __init__(self, operation, category, code, reason, observation=None, *, scope="worker"):
        super().__init__(reason)
        self.details = dict(operation=operation, category=category, code=code, reason=reason,
                            automatic=code != "configuration", observation=observation or {}, scope=scope)


def workload_profiles(value):
    if (not isinstance(value, dict) or value.keys() - WORKLOAD_CLASSES
            or any(type(mib) is not int or not BOUNDED_PUBLICATION // MIB <= mib <= 1_048_576
                   for mib in value.values())):
        raise ValueError("workload_memory_mib requires agent, qualification or git values in whole MiB (640–1048576)")
    return value


def memory_snapshot(scope=None, root=Path("/sys/fs/cgroup")):
    sampled = time.monotonic()
    def counters(path):
        return {key: int(value) for key, value in (line.split() for line in path.read_text().splitlines())}

    def full_pressure(path):
        try:
            match = re.search(r"(?m)^full avg10=(\d+\.\d+)", path.read_text())
            return float(match[1]) if match else None
        except OSError:
            return None

    host = {key: int(value) * 1024 for key, value in re.findall(
        r"(?m)^(MemAvailable|MemTotal):\s+(\d+) kB$", Path("/proc/meminfo").read_text())}
    if not 0 <= host["MemAvailable"] <= host["MemTotal"] or not host["MemTotal"]:
        raise ValueError("Invalid host memory observation")
    groups = {}
    if scope is not None:
        if scope == root or not scope.is_relative_to(root):
            raise ValueError("Invalid worker cgroup")
        for group in (scope, *scope.parents):
            if group == root:
                break

            def bound(name):
                value = (group / f"memory.{name}").read_text().strip()
                return None if value == "max" else int(value)

            current, hard, high = bound("current"), bound("max"), bound("high")
            stats = counters(group / "memory.stat")
            anon = stats["anon"]
            if current is None or min(current, anon, hard if hard is not None else 0,
                                      high if high is not None else 0) < 0:
                raise ValueError("Invalid cgroup memory observation")
            clean = max(0, min(stats.get("file", 0), stats.get("inactive_file", 0))
                        - sum(stats.get(key, 0) for key in ("shmem", "file_dirty", "file_writeback")))
            events = counters(group / "memory.events")
            try:
                local_events = counters(group / "memory.events.local")
            except FileNotFoundError:
                local_events = events if group == scope else {}
            groups[str(group)] = dict(current=current, hard=hard, high=high, anon=anon,
                                      clean_cache=min(clean, current), events=events, local_events=local_events,
                                      pressure=full_pressure(group / "memory.pressure"))
    return dict(available=host["MemAvailable"], total=host["MemTotal"], groups=groups,
                sampled=sampled, pressure=full_pressure(Path("/proc/pressure/memory")))


def memory_decision(sample, category, operation, floor, profiles, remaining, *,
                    exclusive=False, pressure=False, local_scope=None):
    bounded = {"metadata": COORDINATION_MEMORY, "bounded": BOUNDED_PUBLICATION}
    intensive = category in WORKLOAD_CLASSES
    observed = {}

    def wait(code, reason, scope="worker"):
        raise ResourceWait(operation, category, code, reason, observed, scope=scope)

    if (not sample or not 0 <= time.monotonic() - sample["sampled"] <= 5
            or not 0 <= sample["available"] <= sample["total"]):
        wait("observation", "Fresh valid memory observations are unavailable")
    finite = {name: row for name, row in sample["groups"].items() if row["hard"] is not None}
    reserve = COORDINATION_MEMORY if category != "metadata" else 0
    capacity = min([sample["total"], *(row["hard"] for row in finite.values())])
    unprofiled = intensive and category not in profiles
    if unprofiled:
        # A single unprofiled operation aims to reach the smallest soft target,
        # capped by the hard limit with coordination headroom.
        demand = min([capacity - reserve, floor - reserve, *(
            min(row["high"] if row["high"] is not None else row["hard"], row["hard"] - reserve)
            - row["current"] for row in finite.values())])
        demand = max(BOUNDED_PUBLICATION, demand)
    else:
        demand = profiles[category] * MIB if intensive else bounded[category]
    observed.update(host_available_mib=sample["available"] // MIB,
                    host_floor_mib=floor // MIB if intensive else None, demand_mib=(demand + MIB - 1) // MIB,
                    hard_capacity_mib=capacity // MIB, committed_mib=remaining.get(None, 0) // MIB,
                    hard_headroom_mib=min((row["hard"] - row["current"] for row in finite.values()),
                                          default=sample["available"]) // MIB)
    def limiting_scope(limits, needed):
        if limits[None] < needed:
            return "host"
        return "shared" if any(name not in (None, local_scope) and room < needed
                               for name, room in limits.items()) else "worker"

    capacities = {None: sample["total"], **{name: row["hard"] for name, row in finite.items()}}
    if intensive and sample["total"] < floor:
        wait("configuration", "Host capacity is below the intensive admission floor", "host")
    if capacity < demand + reserve:
        wait("configuration", "Operation cannot fit worker or host hard capacity. Check the memory profile and limits.",
             limiting_scope(capacities, demand + reserve))
    if pressure and category != "metadata":
        wait("pressure", "Sustained memory pressure or recent memory exhaustion",
             pressure if isinstance(pressure, str) else "worker")
    if intensive and sample["available"] < floor:
        wait("host_memory", "Available host memory is below the intensive admission floor", "host")
    limits = {None: sample["available"], **{name: row["hard"] - row["current"] for name, row in finite.items()}}
    # Hard admission uses raw charges. Inactive file cache is diagnostic only.
    needed = demand + reserve
    common_needed = BOUNDED_PUBLICATION + reserve if unprofiled else needed
    if any(room < needed for room in limits.values()):
        wait("headroom", "Insufficient current memory headroom for this operation",
             limiting_scope(limits, common_needed))
    unreserved = {name: room - remaining.get(name, 0) for name, room in limits.items()}
    if exclusive and intensive or any(room < needed for room in unreserved.values()):
        wait("reserved", "Memory capacity is reserved by a supervised workload",
             "shared" if exclusive and intensive else limiting_scope(unreserved, common_needed))
    return demand, unprofiled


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
        self.bounded = False

    def start(self, argv, cwd, **options):
        if self.bounded and os.uname().sysname == "Linux":
            argv = ["/usr/bin/prlimit", f"--as={BOUNDED_PROCESS}", "--", *argv]
        return subprocess.Popen(
            argv, cwd=cwd, env=self.env, close_fds=True, start_new_session=True,
            **self.identity, **options,
        )

    def run(self, argv, cwd, *, input_data=None, timeout=60, check=True, limit=EVIDENCE_LIMIT,
            tick=lambda: None, merge_stderr=True):
        if self.bounded:
            limit = min(limit, BOUNDED_BLOB if limit == BOUNDED_BLOB else BOUNDED_LIST)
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
                                if self.bounded:
                                    raise BoundedLimit("Command output exceeds bounded operation envelope")
                                raise AttemptError(f"{Path(argv[0]).name} exceeded output limit")
                    status = process.wait()
                    if self.members():
                        raise AttemptError("Command left engineering processes running",
                                           "interrupted", True)
                    if status and self.bounded and re.search(
                            br"out of memory|cannot allocate memory|failed to mmap", output, re.I):
                        raise BoundedLimit("Command reached bounded address-space limit")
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
        self.on_started = None
        self.outcome = None
        self.reset = 0
        self.role = None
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
                        raise self.disconnect("stdin") from error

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
                        raise self.disconnect("stdout")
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

    def disconnect(self, channel):
        error = AttemptError(f"Codex {channel} closed unexpectedly", "interrupted", not self.role)
        error.classification = "transport"
        return error

    def error(self, data):
        data = data if isinstance(data, dict) else {}
        kind = data.get("codexErrorInfo")
        code = next(iter(kind), None) if isinstance(kind, dict) and len(kind) == 1 else kind
        details = kind.get(code) if isinstance(code, str) and isinstance(kind, dict) else None
        http = details.get("httpStatusCode") if isinstance(details, dict) else None
        category = "unknown"
        if code in ("cyberPolicy", "bioPolicy", "misalignmentPolicyViolation", "tooManyDenials",
                    "inferenceHookDenied", "policyCapacityUnavailable"):
            category = "policy"
            error = AttemptError(f"Codex policy denial ({code}). Resolve the restriction before any further request.")
        elif code == "unauthorized" or http in (401, 403):
            category = "authentication"
            error = AttemptError("ChatGPT sign-in needs operator attention", "awaiting", True)
        elif code in ("usageLimitExceeded", "rateLimitExceeded") or http == 429:
            category = "allowance"
            error = AttemptError("ChatGPT allowance or rate limit reached", "awaiting", not self.role,
                                 max(self.reset, int(time.time()) + 300))
        elif code == "sandboxError":
            category = "sandbox"
            error = AttemptError("Codex sandbox failed", "blocked", True)
        elif code in ("serverOverloaded", "internalServerError", "httpConnectionFailed",
                      "responseStreamConnectionFailed", "responseStreamDisconnected",
                      "responseTooManyFailedAttempts") and http in (None, 408, 500, 502, 503, 504):
            category = "transient"
            error = AttemptError(f"Temporary Codex failure ({code})")
        else:
            error = AttemptError("Codex returned a failed turn or protocol response")
        error.classification, error.native_error = category, data
        return error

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
            credits = rate.get("credits") or {}
            if self.role and (rate.get("spendControlReached") or credits.get("hasCredits")
                              or credits.get("unlimited") or credits.get("balance") not in (None, "0")):
                raise AttemptError("Subscription allowance or credit balance changed", "awaiting", True)
            if self.role and self.reset:
                raise self.error({"codexErrorInfo": "usageLimitExceeded"})
        elif method == "model/rerouted" and self.role:
            raise AttemptError("Codex rerouted the configured model. Inspect access.", "awaiting", True)
        elif method in ("item/started", "item/completed") and self.role:
            self.check_specialist(params.get("item") or {})
        elif method == "error" and not interrupting:
            error = self.error(params.get("error"))
            if params.get("willRetry") and error.classification != "policy":
                return None
            if self.role and (params.get("threadId", self.thread) != self.thread or
                              params.get("turnId", self.turn) != self.turn):
                # Preserve specialist failures. Never use one to authorize a parent retry.
                if error.classification != "policy":
                    error.classification = "specialist"
            raise error
        elif method == "turn/completed":
            turn = params.get("turn")
            if self.role and params.get("threadId") and params["threadId"] != self.thread:
                # Specialist completion never completes the primary turn.
                return None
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

    def check_subscription(self, role):
        self.check_subscriptions({"": role})

    def check_subscriptions(self, roles):
        limits = self.call("account/rateLimits/read", {})
        rate = limits.get("rateLimits") or {}
        credits = rate.get("credits") or {}
        windows = [window for window in (rate.get("primary"), rate.get("secondary")) if window]
        if (windows and any(w.get("usedPercent") == 100 for w in windows)
                and not rate.get("spendControlReached") and credits.get("hasCredits") is False
                and credits.get("unlimited") is False and credits.get("balance") == "0"):
            self.reset = max((w.get("resetsAt") or 0) for w in windows if w.get("usedPercent") == 100)
            raise self.error({"codexErrorInfo": "usageLimitExceeded"})
        if (limits.get("ordinaryUsageAllowed") is not True or rate.get("spendControlReached")
                or rate.get("rateLimitReachedType") or credits.get("hasCredits") is not False
                or credits.get("unlimited") is not False or credits.get("balance") != "0"
                or not windows or any(not 0 <= window["usedPercent"] < 100 for window in windows)):
            raise AttemptError("Verify included usage and zero spendable credits before retry", "awaiting", True)
        params = {"limit": 100, "includeHidden": False}
        catalog = {}
        needed = {role["model"] for role in roles.values()}
        cursors = set()
        while needed - catalog.keys():
            page = self.call("model/list", params)
            for model in page["data"]:
                catalog.setdefault(model["model"], model)
            cursor = page.get("nextCursor")
            if not cursor:
                break
            if cursor in cursors:
                raise AttemptError("Codex model catalog repeated a page", "awaiting", True)
            cursors.add(cursor)
            params = dict(params, cursor=cursor)
        for label, role in roles.items():
            model_id, effort, program = (role[k] for k in ("model", "effort", "cyber_access_program"))
            prefix = f"{label}: " if label else ""
            model = catalog.get(model_id)
            if model is None:
                raise AttemptError(f"{prefix}Codex model {model_id} is unavailable. Check the installed "
                                   "Codex version and ChatGPT access or select an available model.",
                                   "awaiting", True)
            supported = [choice["reasoningEffort"] for choice in model["supportedReasoningEfforts"]]
            if effort not in supported:
                choices = ", ".join(supported) or "(none advertised)"
                raise AttemptError(f"{prefix}Codex model {model_id} does not advertise effort {effort}. "
                                   f"Choose from {choices} in workflow/config.toml.", "awaiting", True)
            programs = (model.get("availableAccessPrograms") or {}).get("cyber")
            if not isinstance(programs, list) or program not in programs:
                raise AttemptError(f"{prefix}Codex access program {program} is unavailable for {model_id}. "
                                   "Check ChatGPT access and the configured model.", "awaiting")

    def check_specialist(self, item):
        if item.get("type") == "subAgentActivity" and item.get("kind") == "started":
            if (item.get("model"), item.get("reasoningEffort")) != (self.role["model"], self.role["effort"]):
                raise AttemptError("Codex specialist did not inherit the configured model and effort",
                                   "awaiting", True)

    def skills(self, directory, names):
        rows = self.call("skills/list", {"cwds": [str(self.workspace)], "forceReload": True})["data"]
        available = {item["path"]: item["name"] for row in rows if row["cwd"] == str(self.workspace)
                     for item in row["skills"] if item["enabled"]}
        inputs = []
        for name in names:
            path = str(directory / name / "SKILL.md")
            if available.get(path) != name:
                raise AttemptError(f"Managed skill {name} is unavailable", "awaiting", True)
            inputs.append({"type": "skill", "name": name, "path": path})
        return inputs

    def initialize(self, *, experimental=False):
        init = {"clientInfo": {"name": "holy-hs5", "version": "1"}}
        if experimental:
            init["capabilities"] = {"experimentalApi": True}
        self.call("initialize", init)
        self.send({"method": "initialized"})
        if self.account:
            result = self.call("account/read", {"refreshToken": False})
            account = result.get("account")
            if not isinstance(account, dict) or account.get("type") != "chatgpt":
                raise AttemptError("ChatGPT sign-in is unavailable", "awaiting", True)

    def open(self, previous, save_thread, *, role=None, last_turn=None, development=False, pending=None):
        self.role = role
        self.initialize(experimental=bool(role))
        settings = {"cwd": str(self.workspace), "approvalPolicy": "on-request",
                    "approvalsReviewer": "user"}
        permission = "holy-development"
        if role:
            if not development:
                permission = "holy-qualification"
            self.check_subscription(role)
            settings.update(model=role["model"], serviceTier=role["service_tier"],
                            config={"default_permissions": permission,
                                    "model_reasoning_effort": role["effort"]})
            if previous:
                settings["excludeTurns"] = True
            else:
                settings["ephemeral"] = False
        if previous:
            settings["threadId"] = previous
        result = self.call("thread/resume" if previous else "thread/start", settings)
        self.thread = result.get("thread", {}).get("id")
        profile = result.get("activePermissionProfile") or {}
        if (not isinstance(self.thread, str) or not THREAD_ID.fullmatch(self.thread)
                or (previous and self.thread != previous) or profile.get("id") != permission
                or result.get("approvalPolicy") != "on-request"
                or result.get("approvalsReviewer") != "user"
                or result.get("cwd") != str(self.workspace)):
            raise AttemptError("Unexpected Codex thread or effective permission policy", "blocked", True)
        if role:
            thread = result["thread"]
            # With Fast disabled, Codex represents Standard as a null effective tier.
            if (result.get("model") != role["model"] or result.get("modelProvider") != "openai"
                    or result.get("reasoningEffort") != role["effort"]
                    or result.get("serviceTier", "") not in (STANDARD_TIER, None)
                    or thread.get("ephemeral") is not False
                    or thread.get("forkedFromId") or thread.get("parentThreadId")
                    or (not previous and thread.get("turns"))
                    or (result.get("sandbox") or {}).get("networkAccess") is not False):
                raise AttemptError("Unexpected Codex role, speed or thread settings", "awaiting", True)
            if pending:
                if not previous or previous != pending["thread"]:
                    raise AttemptError("Missing original pending conversation")
                save_thread(self.thread)
                return self.history(pending)
            if previous:
                recent = self.call("thread/turns/list", {"threadId": previous, "limit": 1,
                                   "sortDirection": "desc", "itemsView": "notLoaded"})["data"]
                if (not recent or recent[0]["id"] != last_turn or recent[0]["status"] != "completed"):
                    raise AttemptError("Saved conversation differs from the last completed turn", "awaiting")
        save_thread(self.thread)

    def history(self, pending):
        """Read the exact successor of the saved cursor. Never infer completion from commentary."""
        params = {"threadId": self.thread, "sortDirection": "desc"}
        page = self.call("thread/turns/list", dict(params, limit=2, itemsView="notLoaded"))
        recent, prior = page["data"], pending["previous"]
        if (not recent or (pending["turn"] and recent[0]["id"] != pending["turn"])
                or (prior and (len(recent) != 2 or recent[1]["id"] != prior
                               or recent[1]["status"] != pending["previous_status"]))
                or (not prior and (len(recent) != 1 or page.get("nextCursor")))):
            raise CheckpointIntegrityError("Native conversation cursor differs from the pending checkpoint")
        turn = recent[0]
        if not THREAD_ID.fullmatch(turn["id"]):
            raise CheckpointIntegrityError("Invalid native turn identity")
        if (turn["status"] == "completed" or not pending.get("prompt_sha256")
                or not pending["turn"] or pending.get("resolved")):
            full = self.call("thread/turns/list", dict(params, limit=1, itemsView="full"))["data"]
            if (len(full) != 1 or full[0].get("itemsView", "full") != "full"
                    or any(full[0].get(k) != turn.get(k) for k in ("id", "status", "error"))):
                raise CheckpointIntegrityError("Native history changed during reconciliation")
            turn = full[0]
            if self.role:
                for item in turn["items"]:
                    self.check_specialist(item)
            messages = [i["content"] for i in turn["items"] if i["type"] == "userMessage"]
            texts = [i["text"] for i in messages[0] if i["type"] == "text"] if len(messages) == 1 else []
            if len(texts) != 1 or (pending.get("prompt_sha256") and sha(texts[0].encode()) != pending["prompt_sha256"]):
                raise CheckpointIntegrityError("Native input differs from submitted prompt")
            turn["prompt"] = texts[0]
        return turn

    def verify_completed_turn(self, entry):
        """Check the retained native input, response and cursor before a compatible continuation."""
        if self.thread != entry["thread"] or not entry.get("prompt_sha256"):
            raise CheckpointIntegrityError("Cannot verify the original completed conversation")
        turn = self.history(entry)
        if turn["status"] != "completed" or turn.get("error"):
            raise CheckpointIntegrityError("Retained native turn is no longer a completed response")
        final = [item["text"] for item in turn["items"] if item["type"] == "agentMessage"
                 and item.get("phase") in (None, "final_answer")]
        if len(final) != 1 or sha(final[0].encode()) != entry["response"]:
            raise CheckpointIntegrityError("Retained native final response differs from the protected artifact")

    def implement(self, prompt, *, skills=(), schema=None):
        params = {"threadId": self.thread,
                  "input": [{"type": "text", "text": prompt, "text_elements": []}, *skills]}
        if self.role:
            params.update(model=self.role["model"], effort=self.role["effort"],
                          cyberAccessProgram=self.role["cyber_access_program"],
                          serviceTierForTurn=self.role["service_tier"], outputSchema=schema)
        started = self.call("turn/start", params)
        self.turn = started.get("turn", {}).get("id")
        if not isinstance(self.turn, str) or not self.turn:
            raise AttemptError("Codex did not return a turn ID", "blocked", True)
        if self.on_started:
            self.on_started(self.turn)
        summary = ""
        while True:
            self.check_time()
            message = self.read()
            try:
                turn = self.event(message)
            except AttemptError as error:
                if (self.role and error.native_error is not None and message.get("method") == "error"
                        and not error.systemic and error.classification != "specialist"):
                    # The error notification can precede the authoritative terminal event.
                    self.deadline = min(self.deadline, time.monotonic() + 5)
                    try:
                        while True:
                            terminal = self.event(self.read())
                            if terminal is not None:
                                self.outcome = terminal.get("status")
                                if terminal.get("error") and error.classification != "policy":
                                    error = self.error(terminal["error"])
                                break
                    except AttemptError as later:
                        if (later.classification != "transport" and str(later) != "Implementation deadline expired"
                                and error.classification != "policy"):
                            raise
                    raise error
                raise
            if turn is not None:
                self.outcome = turn.get("status")
                if self.outcome != "completed" or turn.get("error"):
                    raise self.error(turn.get("error"))
                if self.role and not summary:
                    error = AttemptError("Codex returned no final WorkflowV2 artifact")
                    error.classification = "transport"
                    raise error
                return summary
            if message.get("method") == "item/completed":
                params = message["params"]
                item = params.get("item") or {}
                if (params.get("threadId") == self.thread and params.get("turnId") == self.turn
                        and item.get("type") == "agentMessage" and isinstance(item.get("text"), str)):
                    if not self.role:
                        summary = item["text"][:16000]
                    elif item.get("phase") in (None, "final_answer"):
                        summary = item["text"]

    def interrupt(self, pending_turn=None):
        target = self.turn or pending_turn
        if self.thread and isinstance(target, str) and not self.process.stdin.closed:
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
    runner.bounded = os.environ.get("HOLY_HS5_BOUNDED") == "1"
    status = lambda *args, **kwargs: git(runner, workspace, *args, **kwargs)
    text = lambda *args: git_text(runner, workspace, *args)
    files = set(status("ls-files", "-z", "--cached", "--others", "--exclude-standard")[1].split(b"\0"))
    files.discard(b"")
    files.update(os.fsencode(name) for name in extra)
    if runner.bounded and (len(files) > BOUNDED_LIST // 256 or any(len(name) > 4096 for name in files)):
        raise BoundedLimit("Index path count or width exceeds bounded snapshot envelope")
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
        index.bounded = runner.bounded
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
                        opened = os.fstat(stream.fileno())
                        if not stat.S_ISREG(opened.st_mode):
                            raise AttemptError("Source file changed type")
                        if runner.bounded and opened.st_size > BOUNDED_BLOB:
                            raise BoundedLimit("Source file exceeds bounded snapshot envelope")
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
                if runner.bounded:
                    raise BoundedLimit("Source exceeds bounded snapshot envelope")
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
            # Only the coordinator owns the export. Copies made by the engineer
            # should retain owner-write permission for use in test scratch.
            path.chmod(0o755 if mode == b"100755" else 0o644)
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
    owner = os.geteuid()
    root = destination.lstat()
    if root.st_uid != owner or not stat.S_ISDIR(root.st_mode) or stat.S_IMODE(root.st_mode) != 0o755:
        raise AttemptError("Unsafe qualification source root", systemic=True)
    for path in destination.rglob("*"):
        entry = path.lstat()
        permissions = stat.S_IMODE(entry.st_mode)
        if entry.st_uid != owner:
            raise AttemptError("Qualification source owner changed", systemic=True)
        if stat.S_ISDIR(entry.st_mode):
            if permissions != 0o755 or path.relative_to(destination) not in directories:
                raise AttemptError("Unsafe or unexpected qualification source directory", systemic=True)
            continue
        name = str(path.relative_to(destination))
        if stat.S_ISLNK(entry.st_mode):
            mode, data = b"120000", os.fsencode(os.readlink(path))
        elif stat.S_ISREG(entry.st_mode):
            if permissions not in (0o644, 0o755) or entry.st_nlink != 1:
                raise AttemptError("Unsafe qualification source file permissions or links", systemic=True)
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
