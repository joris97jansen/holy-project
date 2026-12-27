"""Controller-supplied preflight for an authorized, program-only retained installation."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tempfile


NAMES = ("holy-hs5.py", "hs5_runtime.py", "workflow_v2.py", "hs5_publication.py")
HEX = re.compile(r"[a-f0-9]{64}")


def encoded(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True) + "\n").encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def checked_file(path):
    entry = path.lstat()
    require(stat.S_ISREG(entry.st_mode) and entry.st_uid == os.geteuid()
            and entry.st_nlink == 1 and not entry.st_mode & 0o022, "Unsafe retained installation file")
    return entry


def ordinary(path, limit=8 << 20):
    require(checked_file(path).st_size <= limit, "Retained installation input exceeds the read limit")
    return path.read_bytes()


def directory(path):
    entry = path.lstat()
    require(path == path.resolve() and entry.st_uid == os.geteuid() and stat.S_ISDIR(entry.st_mode)
            and not entry.st_mode & 0o022, "Unsafe retained installation directory")


@contextmanager
def registered_state(state_dir, anchor):
    # This gate precedes every import of installed bytes, including the first maintenance preview.
    # HS9 and HS10 share this protected ledger/anchor representation and locking protocol.
    directory(state_dir)
    directory(anchor)
    with os.fdopen(os.open(state_dir / "lock", os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        fcntl.flock(stream, fcntl.LOCK_SH | fcntl.LOCK_NB)
        state = json.loads(ordinary(state_dir / "ledger.json", 64 << 20))
        require(isinstance(state["generation"], str)
                and state["generation"] == ordinary(anchor / "generation", 128).decode().strip(),
                "Protected ledger generation differs from its host anchor")
        yield state


def programs(path):
    directory(path)
    return {name: ordinary(path / name) for name in NAMES}


def hashes(contents):
    return {name: digest(raw) for name, raw in contents.items()}


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save_bundle(cache, contents, install):
    # The complete verified predecessor and its authorization become visible together.
    with tempfile.TemporaryDirectory(prefix=".prepare-", dir=cache.parent) as temp:
        staged = Path(temp) / "bundle"
        staged.mkdir(mode=0o700)
        for name, data in {**contents, "installation.json": encoded(install)}.items():
            with (staged / name).open("xb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        fsync_dir(staged)
        staged.rename(cache)
        fsync_dir(cache.parent)


def verify_shared_observation(progress, decision, writer, read_answer):
    proofs = [turn["evidence_input"] for turn in (decision, writer)]
    shared = set(proofs[0]["receipts"]).intersection(proofs[1]["receipts"])
    observed = False
    for job in progress["evidence_jobs"]:
        ref = job["receipt"]
        if ref["sha256"] not in shared:
            continue
        receipt = read_answer(ref)
        require(receipt["binding"] == job["binding"] and receipt["selectors"] == job["selectors"],
                "Historical evidence differs from its reservation")
        if job["binding"].get("subject") != decision["subject"]:
            continue
        for index, item in enumerate(receipt["results"]):
            if (item["selector"] == {"kind": "qualification"} and item["evidence"]["result"] == "observed"
                    and all(proof["applicability"][proof["receipts"].index(ref["sha256"])][index] == "current"
                            for proof in proofs)):
                observed = True
    require(observed, "Missing shared applicable predecessor qualification receipt")


def runtime(action, payload, config_dir, program_dir, read, stopped, state_dir, anchor, replace=None):
    require(action in ("inspect", "reserve"), "Unknown installation operation")
    attempt, review = payload["attempt"], payload["review"]
    require(isinstance(attempt, str) and re.fullmatch(r"[1-9]\d*-[1-9]\d*-[a-f0-9]{8}", attempt)
            and isinstance(review, str) and HEX.fullmatch(review), "Invalid retained checkpoint selector")
    proposed = payload["proposed_programs"]
    require(isinstance(proposed, dict) and set(proposed) == set(NAMES)
            and all(isinstance(v, str) and HEX.fullmatch(v) for v in proposed.values()), "Invalid program manifest")
    key = {name: payload[name] for name in ("attempt", "review", "proposed_programs", "target")}
    key_digest = digest(encoded(key))
    directory(config_dir)
    directory(config_dir / "revisions")
    parent = config_dir / "retained-runtime"
    cache = parent / key_digest
    saved = None
    if os.path.lexists(parent):
        directory(parent)
    if os.path.lexists(cache):
        directory(cache)
        saved = json.loads(ordinary(cache / "installation.json"))
        require(all(saved.get(k) == v for k, v in key.items()), "Different retained installation reservation")
    active = (config_dir / "active").resolve(strict=True)
    require(active.parent == config_dir / "revisions" and HEX.fullmatch(active.name), "Invalid active revision")
    directory(active)
    settings = json.loads(ordinary(config_dir / "settings.json"))
    require(settings["target"] == payload["target"], "Retained installation target changed")
    files = {}
    for path in active.rglob("*"):
        if path.is_dir():
            directory(path)
        else:
            checked_file(path)
            with path.open("rb") as stream:
                files[str(path.relative_to(active))] = hashlib.file_digest(stream, "sha256").hexdigest()
    require("target.json" not in files, "Deployment target unexpectedly present in retained definitions")
    files["target.json"] = digest(encoded(settings["target"]))
    def source(manifest):
        return digest(encoded(dict(files=files, programs=manifest)))
    installed_bytes = programs(program_dir)
    installed = hashes(installed_bytes)
    prior_bytes = programs(cache) if saved else installed_bytes
    previous = hashes(prior_bytes)
    original, destination = source(previous), source(proposed)
    if saved:
        require(previous == saved["previous_programs"] and original == saved["previous_source"]
                and destination == saved["source"] and active.name in (original, destination),
                "Predecessor bundle or registered definitions changed")
    else:
        require(active.name == original, "Installed programs do not match the active source; missing exact reservation")
    require(original != destination and all(installed[n] in (previous[n], proposed[n]) for n in NAMES),
            "Installed runtime differs from the reviewed program sets")
    with registered_state(state_dir, anchor) as state:
        old_revision = state["configurations"].get(original)
        require(old_revision and (not saved or old_revision == saved["previous_revision"]),
                "Predecessor program source is unregistered")
        if saved and state["generation"] != saved["generation"]:
            require(active.name == destination and installed == proposed and state["configurations"].get(destination),
                    "Protected checkpoint differs from the authorized installation")
    if action != "inspect":
        require(stopped(), "Both loaded workers must be stopped before program replacement")

    # Read under one coherent predecessor even if an interrupted installer has changed individual active files.
    with tempfile.TemporaryDirectory(prefix="holy-runtime-read-") as temp:
        reader = Path(temp) / NAMES[0]
        for name, data in prior_bytes.items():
            (reader.parent / name).write_bytes(data)
        def get(*args):
            return json.loads(read(reader, *args))
        state, config = get("status"), get("configuration")
        require(config["files"] == files and config["programs"] == previous and config["source"] == original
                and state["configurations"].get(original) == config["revision"], "Predecessor policy is unregistered")
        issue = attempt.split("-")[0]
        history = state["attempts"].get(issue, [])
        record = history[-1] if history else {}
        require(record.get("id") == attempt and record["approved"] == state["approvals"].get(issue)
                and not state["manual"] and not state["hold"], "Retained grant, hold or manual ownership changed")
        if action != "inspect":
            require(state["paused"], "Pause admissions before replacing programs")
        link = record["progress"].get("continuation", {})
        if (saved and active.name == destination and installed == proposed
                and state["configurations"].get(destination) == link.get("revision") and link.get("revision")
                and link.get("previous") == saved["previous_revision"] and link.get("checkpoint") == saved["record_sha256"]):
            require(action == "inspect", "Retained installation is already bound")
            return dict(install=saved, committed=True, paused=state["paused"])
        require(active.name == original or saved and destination not in state["configurations"],
                "Active source changed before retained installation")
        require(not any(h and (h[-1]["status"] in ("creating", "running", "qualifying", "stopping",
                                                      "premerge-approved", "merge-ready") or h[-1].get("draft_pending"))
                        for h in state["attempts"].values()),
                "Resolve outstanding execution or publication before replacing the runtime")
        for number, grant in state["approvals"].items():
            other = state["attempts"].get(number, [])
            if number != issue:
                require(other and grant.get("fresh_after") != other[-1]["id"] and
                        other[-1]["status"] in ("accepted", "rejected", "superseded"),
                        "An unrelated unfinished grant still requires its installed runtime")
        progress = record["progress"]
        require(record["status"] == "blocked" and progress["stage"] == "plan" and progress["finished"]
                and not progress["pending"] and progress["role"] in ("implementation", "reviewer")
                and link.get("revision", record["approved"]["configuration"]) == config["revision"],
                "Retained plan checkpoint or configuration changed")
        turns = progress["turns"]
        writer = progress["role"] == "implementation"
        step = turns[-2] if writer else turns[-1]
        def answer(step):
            raw = read(reader, "evidence", issue, str(record["number"]), step["file"])
            require(digest(raw) == step["sha256"], "Protected plan response digest differs")
            return json.loads(raw)
        decision = answer(step)
        require(step["sha256"] == review and decision.get("verdict") == ("REVISE" if writer else "BLOCKED")
                and ((decision.get("A") or decision.get("B")) if writer else not decision.get("A") and decision.get("B"))
                and not decision.get("owner_action") and not decision.get("evidence_requests"),
                "Independent review differs from the confirmed checkpoint")
        install = dict(key, source=destination, previous_source=original, previous_programs=previous,
                       previous_revision=config["revision"], record_sha256=digest(encoded(record)),
                       generation=state["generation"])
        if writer:
            request = answer(turns[-1])
            require(turns[-1].get("evidence_request") and request.get("evidence_requests") == [{"kind": "qualification"}]
                    and not request.get("owner_action"), "Missing completed writer evidence request")
            install["request"] = turns[-1]["sha256"]
            verify_shared_observation(progress, step, turns[-1], answer)
        require(not saved or install == saved, "Protected checkpoint differs from the authorized installation")
        require(action == "inspect" or install == payload, "Retained installation no longer matches confirmation")
        info = get("revision", issue)
        require(info["eligible"] and info["revision"] == record["approved"]["revision"]
                and info["configuration"] == config["revision"], "Issue eligibility or bound revision changed")
    if action == "reserve":
        validate, replacement = replace
        validate(record, install)
        require(stopped(), "Both workers must remain stopped after validation")
        # Close the interval occupied by GitHub and protected source checks before preserving any authority.
        with registered_state(state_dir, anchor) as state:
            require(state["paused"] and not state["hold"] and not state["manual"]
                    and state["generation"] == install["generation"], "Checkpoint changed while verifying installation")
            if not saved:
                parent.mkdir(mode=0o700, exist_ok=True)
                directory(parent)
                fsync_dir(config_dir)
                save_bundle(cache, prior_bytes, install)
            return copy_programs(replacement, program_dir)
    return dict(install=install, record=record, paused=state["paused"], committed=False)


# This process imports only the four fresh proposed files in a private directory.
# It checks retained artifacts through the same bounded predicate used at activation.
PREFLIGHT = """
import json, runpy, sys
program = runpy.run_path(sys.argv[1])
host = program['Host']()
host._diagnostic_scope = host.in_slice()
record, install = json.load(sys.stdin)
host.storage()
host.launchers()
if host.other_work():
    raise SystemExit('Close manual engineering sessions before continuation')
prior = program['workflow'].load(program['REVISIONS']/install['previous_source'], host.config,
                                 previous_programs=install['previous_programs'])
if prior['revision'] != install['previous_revision']:
    raise SystemExit('Previous registered configuration changed')
def check():
    if 'request' in install:
        host.retained_writer(record, install, prior)
    else:
        issue = host.authorized_issue(record['approved'])
        host.retained_plan(record, install['review'], issue)
host.bounded_operation('verify retained planning checkpoint', check)
"""


def check_proposed(dispatcher, record, install):
    uid = pwd.getpwnam("holy-engineer").pw_uid
    subprocess.run(["/usr/bin/systemd-run", "--pipe", "--wait", "--collect", "--quiet", f"--slice=user-{uid}.slice",
                    sys.executable, "-IB", "-c", PREFLIGHT, dispatcher], input=encoded([record, install]), check=True)


def replace_programs(payload, config_dir, program_dir, read, stopped, check, state_dir, anchor):
    install = payload["authorization"]
    contents = {name: data.encode() for name, data in payload["programs"].items()}
    require(set(contents) == set(NAMES) and hashes(contents) == install["proposed_programs"],
            "Proposed program bytes differ from the authorized manifest")
    directory(config_dir)
    directory(state_dir)
    lock = os.open(state_dir / "execution-lock", os.O_NOFOLLOW | os.O_CREAT | os.O_RDWR, 0o600)
    with os.fdopen(lock, "rb") as stream, tempfile.TemporaryDirectory(prefix="holy-runtime-verify-") as temp:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for name, raw in contents.items():
            (Path(temp) / name).write_bytes(raw)
        def verify(record, authorized):
            check(Path(temp) / NAMES[0], record, authorized)
        changed = runtime("reserve", install, config_dir, program_dir, read, stopped, state_dir, anchor, (verify, contents))
        require(stopped() and hashes(programs(program_dir)) == install["proposed_programs"],
                "Incomplete reviewed program replacement or active workers")
        return changed


def copy_programs(contents, program_dir):
    changed = False
    for name in NAMES:
        if ordinary(program_dir / name) == contents[name]:
            continue
        with tempfile.NamedTemporaryFile(dir=program_dir, delete=False) as staged:
            path = Path(staged.name)
            try:
                staged.write(contents[name])
                staged.flush()
                os.fchmod(staged.fileno(), 0o644)
                os.fsync(staged.fileno())
                os.replace(path, program_dir / name)
                fsync_dir(program_dir)
                changed = True
            finally:
                path.unlink(missing_ok=True)
    return changed


def workers_stopped():
    output = subprocess.check_output(["/usr/bin/systemctl", "show", "holy-hs5.service", "holy-hs5-peer.service",
                                      "-p", "Id,LoadState,ActiveState"], text=True)
    rows = [dict(line.split("=", 1) for line in group.splitlines()) for group in output.strip().split("\n\n")]
    return ({row.get("Id") for row in rows} == {"holy-hs5.service", "holy-hs5-peer.service"} and len(rows) == 2
            and all(row.get("LoadState") == "loaded" and row.get("ActiveState") in ("inactive", "failed") for row in rows))


def read_dispatcher(path, *args):
    return subprocess.check_output([sys.executable, "-IB", path, *args])


if __name__ == "__main__":
    try:
        config_dir, program_dir = Path("/etc/holy-hs5"), Path("/usr/local/lib/holy-hs5")
        state_dir, anchor = Path("/srv/engineering/.holy-hs5"), Path("/var/lib/holy-hs5")
        payload = json.load(sys.stdin)
        if sys.argv[1] == "inspect":
            print(json.dumps(runtime("inspect", payload, config_dir, program_dir, read_dispatcher, workers_stopped,
                                     state_dir, anchor)))
        elif sys.argv[1] == "install":
            if replace_programs(payload, config_dir, program_dir, read_dispatcher, workers_stopped,
                                check_proposed, state_dir, anchor):
                print("Installed reviewed programs")
        else:
            raise ValueError("Invalid installer action")
    except (ValueError, KeyError, TypeError, IndexError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"Retained installation preflight failed: {error}" if isinstance(error, ValueError) else
                 f"Retained installation preflight failed ({type(error).__name__})")
