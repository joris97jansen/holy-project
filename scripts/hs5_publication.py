"""Borrowser GitHub operations for WorkflowV2. Only the dispatcher calls these."""
from base64 import b64encode
from collections import Counter
from io import BytesIO
from itertools import islice
import json
import re
import time
from urllib.parse import urlencode
from zipfile import BadZipFile, ZipFile

from hs5_runtime import AttemptError, BOUNDED_BLOB, BOUNDED_LIST, BoundedLimit, EVIDENCE_LIMIT, git, sha

PUBLISHING = "publishing"
CI = "hosted-ci"
PR_CHANGED = "PR identity, issue link, target, head or auto-merge setting changed"
COMMIT_CHANGED = "GitHub commit, parents or tree differ from the approved source"
OID = re.compile(r"[0-9a-f]{40}")


def require(ok, reason):
    if not ok:
        raise AttemptError(reason)


def commit(api, oid, tree=None, parents=None):
    require(OID.fullmatch(oid), "Missing GitHub commit identity")
    obj, _ = api.get("/git/commits/" + oid)
    actual = obj["tree"]["sha"]
    require(obj["sha"] == oid and OID.fullmatch(actual) and (tree is None or tree == actual)
            and (parents is None or [p["sha"] for p in obj["parents"]] == parents),
            COMMIT_CHANGED)
    return actual


def integration_tree(host, base, master, tree):
    if host.worker.bounded:
        raise BoundedLimit("Integration reconstruction requires intensive Git admission")
    with host.workload("reconstruct integration", "git"):
        return _integration_tree(host, base, master, tree)


def _integration_tree(host, base, master, tree):
    """Run Git's three-way merge without updating any refs, index or workspace."""
    # Git 2.43 needs a commit, even for an unpublished candidate. Give the
    # exact snapshot its real base without using the moving issue branch.
    snapshot = host.git(host.canonical, "-c", "user.name=HS5", "-c", "user.email=hs5@localhost",
                        "commit-tree", tree, "-p", base, "-m", "Integration preview")
    status, data = git(host.worker, host.canonical, "merge-tree", "--write-tree", "--name-only",
                       "-z", master, snapshot, check=False, timeout=120)
    merged, *paths = data.partition(b"\0\0")[0].rstrip(b"\0").decode().split("\0")
    require(OID.fullmatch(merged) and status == int(bool(paths)), "Cannot verify Git integration")
    return merged, paths


def create_commit(host, api, record, candidate, parents, policy):
    # Upload only objects in the reviewed tree. Neither Git nor an agent sees the token.
    def raw(*args, limit=EVIDENCE_LIMIT):
        return git(host.worker, record["workspace"], *args, limit=limit)[1]

    tree = candidate["source_tree"]
    delta = raw("diff-tree", "-r", "--raw", "--no-abbrev", "--no-renames", "-z",
                record["base_tree"], tree).split(b"\0")
    bounded = host.worker.bounded
    if bounded and len(delta) > BOUNDED_LIST // 128:
        raise BoundedLimit("Too many changed paths for bounded publication")
    entries = []
    changed = []
    for header, name in zip(delta[::2][:-1], delta[1::2], strict=True):
        before, after, _, blob, status = header.decode().lstrip(":").split()
        path = name.decode()
        require(not path.startswith(".github/workflows/") and status in ("A", "M", "D", "T"),
                "Publication would change workflows or an unsupported Git entry")
        if bounded and (len(name) > 4096 or status != "D" and int(raw("cat-file", "-s", blob)) > BOUNDED_BLOB):
            raise BoundedLimit("Changed path or blob exceeds bounded publication envelope")
        changed.append((path, before, after, blob, status))
    api.reserve(3 + sum(status != "D" for _, _, _, _, status in changed))
    for path, before, after, blob, status in changed:
        if status != "D":
            data = raw("cat-file", "blob", blob, limit=BOUNDED_BLOB if bounded else EVIDENCE_LIMIT)
            obj, _ = api.request("POST", "/git/blobs", {"content": b64encode(data).decode(), "encoding": "base64"})
            require(obj["sha"] == blob, "Published blob differs from qualification")
        entries.append(dict(path=path, type="blob", mode=before if status == "D" else after,
                            sha=None if status == "D" else blob))
    result, _ = api.request("POST", "/git/trees", {"base_tree": record["base_tree"], "tree": entries})
    require(result["sha"] == tree, "Publication tree differs from the independently approved tree")
    # Stable Git inputs make a lost POST response safe to replay.
    identity = dict(name=policy["author"], email=policy["email"],
                    date=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record["started"])))
    message = f'{record["approved"]["slug"]} (#{record["issue"]})'
    result, _ = api.request("POST", "/git/commits", dict(message=message, tree=tree, parents=parents,
                                                         author=identity, committer=identity))
    commit(api, result["sha"], tree, parents)
    return result["sha"]


def marker(record):
    return f'<!-- holy:{record["id"]} -->'


def verify_pr(pr, project, record, head):
    pub = record["publication"]
    require(pr["number"] == pub.get("pr", pr["number"]) and pr["node_id"] == pub.get("node", pr["node_id"])
            and pr["head"]["repo"]["full_name"] == pr["base"]["repo"]["full_name"] == project["repository"]
            and pr["head"]["ref"] == record["branch"] and pr["head"]["sha"] == head
            and pr["base"]["ref"] == project["base_branch"] and not pr.get("auto_merge")
            and marker(record) in (pr["body"] or "")
            and f'Closes #{record["issue"]}' in pr["body"].splitlines(),
            PR_CHANGED)


def interrupted_update(record):
    """A previous dispatcher could stop between updating an existing ref and recording it."""
    pub = record.get("publication", {})
    return (record["status"] == "blocked" and record.get("resume_status") == PUBLISHING
            and record.get("reason") == PR_CHANGED and pub.get("pr") and pub.get("head")
            and pub.get("target") and not record["progress"]["pending"])


def invalidated_closeout(record):
    invalidation = record.get("publication", {}).get("readiness_invalidated")
    return record["status"] == "blocked" and invalidation and not invalidation.get("disposition")


def draft(api, pr, value):
    if pr["draft"] == value:
        return
    mutation = "convertPullRequestToDraft" if value else "markPullRequestReadyForReview"
    query = ("mutation($id:ID!) { " + mutation +
             "(input:{pullRequestId:$id}) { pullRequest { id isDraft headRefOid } } }")
    reply, _ = api.request("POST", "/graphql", {"query": query, "variables": {"id": pr["node_id"]}})
    require(not reply.get("errors"), "GitHub denied draft transition. Check pull request permissions.")
    result = reply["data"][mutation]["pullRequest"]
    require(result["id"] == pr["node_id"] and result["isDraft"] == value
            and result["headRefOid"] == pr["head"]["sha"], "PR changed during draft transition")


def progress(api, pr, record, message):
    # Maintain one line in our draft body. Keep owner edits outside it intact.
    tag = marker(record)
    body = pr["body"] or ""
    updated = "\n".join(tag + " " + message if line.startswith(tag) else line for line in body.split("\n"))
    if updated != body:
        api.request("PATCH", f'/pulls/{pr["number"]}', {"body": updated})


def publish(host, api, project, record, policy, authorized):
    pub, branch = record["publication"], record["branch"]
    require(branch == f'feat/{record["issue"]}-{record["approved"]["slug"]}', "Unexpected issue branch")
    candidate = record["progress"]["candidate"]
    tree = candidate["source_tree"]
    parents = [pub.get("head", record["base"])]
    if "integrate_base" in pub:
        require("head" in pub and pub["integrate_base"] == record["base"], "Changed integration base")
        parents.append(record["base"])
    target = pub.get("target")
    if target is None:
        require(tree != pub.get("tree"), "Correction did not change the failed candidate")
        def upload():
            authorized()
            return create_commit(host, api, record, candidate, parents, policy)

        target = host.bounded_operation("upload approved Git objects", upload)
        pub["target"] = target
        pub.setdefault("commits", []).append(target)
        host.publication_checkpoint(record, publication=pub)
    require(pub.get("commits", [])[-1:] == [target], "Published target differs from the reserved commit")
    commit(api, target, tree, parents)
    ref = "/git/ref/heads/" + branch
    current, _ = api.request("GET", ref, missing=True)
    old = current["object"]["sha"] if current else None
    if interrupted_update(record) or "head_wait" in pub:
        require(old == target, "Interrupted publication differs from the intended remote target")
    require(old in (target, pub.get("head")), "Issue branch moved or disappeared")

    def visible(pr, expected):
        require(pr["draft"] and pr["state"] == "open" and not pr["merged"], "Expected an open draft for this publication")
        # GitHub's PR view can lag its ref across polls or a restart. Only the
        # exact previous head may lag, and only after verifying the new ref.
        if expected == target and pub.get("head") and pr["head"]["sha"] == pub["head"]:
            verify_pr(pr, project, record, pub["head"])
            authorized()
            if "head_wait" not in pub:
                pub["head_wait"] = time.time()
                host.publication_checkpoint(record, publication=pub)
            require(time.time() - pub["head_wait"] < 60 * policy["ci_timeout_minutes"],
                    "Draft head did not converge with the published ref")
            return False
        verify_pr(pr, project, record, expected)
        return True

    query = urlencode({"head": project["repository"].split("/")[0] + ":" + branch, "state": "all"})
    matches = list(islice(api.pages("/pulls?" + query), 2))
    require(len(matches) <= 1 and (matches or "pr" not in pub), "Unexpected PR history on the issue branch")
    if matches:
        pr = api.get(f'/pulls/{matches[0]["number"]}')[0]
        if not visible(pr, old):
            return
        pub.update(pr=pr["number"], node=pr["node_id"])
    authorized()
    if old is None:
        api.request("POST", "/git/refs", {"ref": "refs/heads/" + branch, "sha": target})
    elif old != target:
        api.request("PATCH", "/git/refs/heads/" + branch, {"sha": target, "force": False})
    require(api.get(ref)[0]["object"]["sha"] == target, "Published ref differs from the approved commit")
    if not matches:
        authorized()
        issue = record["issue"]
        scope, available = [], 4000
        for plus, minus, path in candidate["changed_files"]:
            if len(path) <= available and re.fullmatch(r"[a-zA-Z0-9._/-]+", path):
                row = f"- `{path}` (+{plus}/-{minus})"
                if len(row) >= available:
                    break
                scope.append(row)
                available -= len(row) + 1
        pr, _ = api.request("POST", "/pulls", dict(head=branch, base=project["base_branch"], draft=True,
            title=f'#{issue} {record["approved"]["slug"].replace("-", " ")}',
            body=f"Closes #{issue}\n\n## Scope\n\n" + "\n".join(scope) + "\n\n"
                 f"{marker(record)} Independent source review passed. Hosted CI pending."))
    pr = api.get(f'/pulls/{pr["number"]}')[0]
    if not visible(pr, target):
        return
    require(api.get(ref)[0]["object"]["sha"] == target, "Issue branch moved before checkpoint")
    pub.update(pr=pr["number"], node=pr["node_id"])
    authorized()
    pub.pop("target")
    pub.pop("head_wait", None)
    pub.pop("integrate_base", None)
    pub.update(pr=pr["number"], node=pr["node_id"], parent=parents[0], parents=parents, tree=tree, head=target,
               ci_base=pr["base"]["sha"], stale_runs=[],
               submitted=time.time())
    checkpoint = dict(publication=pub, status=CI, reason=None)
    if "resume_status" in record:
        checkpoint["resume_status"] = None
    checkpoint["publication"].pop("observed_ci", None)
    host.publication_checkpoint(record, **checkpoint)
    progress(api, pr, record, f"Local qualification and independent reviews passed for {target}. Hosted CI pending.")


def observed_page(api, path, key):
    result, link = api.get(path + ("&" if "?" in path else "?") + "per_page=100")
    rows = result.get(key) if isinstance(result, dict) else None
    if not isinstance(rows, list):
        return [], False
    return rows, 'rel="next"' not in link and result.get("total_count") == len(rows)


def page(api, path, key):
    rows, complete = observed_page(api, path, key)
    require(complete, "Incomplete GitHub evidence: " + key)
    return rows


def runs_for_head(api, pr, policy, *, observation=None):
    head = pr["head"]["sha"]
    runs, complete = observed_page(api, f"/actions/workflows/{policy['workflow']}/runs?event=pull_request&head_sha={head}",
                                   "workflow_runs")
    if observation is None:
        require(complete, "Incomplete GitHub evidence: workflow_runs")
    else:
        recognized = []
        for row in runs:
            try:
                valid = (all(type(row[k]) is int and row[k] > 0 for k in
                             ("id", "run_attempt", "check_suite_id", "workflow_id"))
                         and all(isinstance(row[k], str) for k in ("head_sha", "head_branch", "path", "event"))
                         and OID.fullmatch(row["head_sha"])
                         and all(isinstance(row[k]["full_name"], str) for k in ("repository", "head_repository"))
                         and isinstance(row["pull_requests"], list)
                         and all(type(p["number"]) is int and all(isinstance(p[k]["sha"], str)
                                 and OID.fullmatch(p[k]["sha"]) for k in ("head", "base")) for p in row["pull_requests"])
                         and row["status"] in ("queued", "in_progress", "completed", "waiting", "requested", "pending"))
            except (KeyError, TypeError):
                valid = False
            if valid:
                recognized.append(row)
        observation["complete"] = complete and len(recognized) == len(runs)
        runs = recognized
    return [r for r in runs if r["head_sha"] == head and r["head_branch"] == pr["head"]["ref"]
            and r["event"] == "pull_request" and r["path"] == ".github/workflows/" + policy["workflow"]
            and r["workflow_id"] == policy["workflow_id"]
            and r["repository"]["full_name"] == r["head_repository"]["full_name"] == pr["head"]["repo"]["full_name"]]


def review_evidence(api, report, save, previous=None):
    """Fetch once per independent review. Keep large logs out of the conversation and ledger."""
    files = {}
    remaining = EVIDENCE_LIMIT

    def retain(name, data):
        nonlocal remaining
        remaining -= len(data)
        require(data and remaining >= 0, "Empty or oversized Actions evidence: " + name)
        files[save(name, data)] = sha(data)

    def job_log(job):
        log, _ = api.request("GET", f'/actions/jobs/{job["id"]}/logs', log=True)
        retain(f'job-{job["id"]}.log', log.encode())
        return log

    integration = report["integration"]
    workflow = api.get(f'/contents/{report["workflow"]}?ref={integration}')[0]
    require(OID.fullmatch(workflow["sha"]), "Missing workflow blob")
    evidence = dict(files=files, workflow_blob=workflow["sha"])
    reference = "provenance_job" not in report
    summary_jobs = ("CI qualification", "Rust (ubuntu-latest)") if reference else ()
    success = report["conclusion"] == "success"
    for job in report["jobs"]:
        if success and job["result"] == "success":
            log = job_log(job)
            if job["name"] == report.get("provenance_job", "Source and provenance"):
                expected = (f'integration_commit={integration} integration_tree={report["integration_tree"]} '
                            f'parents={report["base"]} {report["head"]}')
                require(re.findall(r"(?m)^(?:\d{4}-\S+ )?(integration_commit=[^\r\n]+)", log) == [expected],
                        "Missing or conflicting checkout provenance for the tested integration")
        elif job["result"] == "failure":
            log = job_log(job)
            # Keep the failing diagnostic in the prompt even if post-job cleanup is long.
            excerpts = evidence.setdefault("failed_logs", {})
            if len(excerpts) < 3 and job["name"] not in summary_jobs:
                end = log.rfind("##[error]")
                excerpts[job["name"]] = log[max(0, end-10000):end+2000] if end >= 0 else log[-12000:]

    # A successful rerun must still let the reviewer inspect the original failure.
    failed = previous if previous and previous["conclusion"] == "failure" else report
    lanes = [j for j in failed["jobs"] if j["result"] == "failure"
             and j["name"] not in summary_jobs][:3]
    if lanes:
        if failed is not report:
            evidence["prior_failure"] = dict(run=failed["run"], attempt=failed["attempt"], jobs=lanes,
                                             head=failed["head"], base=failed["base"], integration=failed["integration"])
            for job in lanes:
                job_log(job)
        base = failed["base"]
        filename = report["workflow"].split("/")[-1]
        runs = page(api, f'/actions/workflows/{filename}/runs?event=push&head_sha={base}', "workflow_runs")
        for run in runs:
            if (run["event"] == "push" and run["head_branch"] == report.get("target", "master") and run["head_sha"] == base
                    and run["workflow_id"] == report["workflow_id"] and run["status"] == "completed"):
                rid, attempt = run["id"], run["run_attempt"]
                jobs = page(api, f"/actions/runs/{rid}/attempts/{attempt}/jobs", "jobs")
                matched = [j for j in jobs if j["head_sha"] == base and j["run_id"] == rid
                           and j["run_attempt"] == attempt and j["name"] in {l["name"] for l in lanes}]
                evidence["baseline"] = dict(base=base, run=rid, attempt=attempt,
                                            jobs=[[j["name"], j["id"], j["conclusion"]] for j in matched])
                for job in matched:
                    job_log(job)
                break

    if not success or not reference:
        return evidence
    for name, aid, digest in report.get("artifacts", []):
        if name != f'ag2-linux-x86-64-{integration}-{report["attempt"]}':
            continue
        data, _ = api.request("GET", f"/actions/artifacts/{aid}/zip", archive=True)
        require("sha256:" + sha(data) == digest, "AG2 artifact digest mismatch")
        try:
            with ZipFile(BytesIO(data)) as archive:
                for member in ("environment.log", "native-status.txt", "native.log", "conformance.log",
                               "ag41-witness-status.json", "ag41-witness.log", "result.txt"):
                    info = archive.getinfo(member)
                    require(info.file_size <= 1024 * 1024, "Oversized AG2 evidence")
                    retain(f"ag2-{aid}-{member}", archive.read(info))
                status = json.loads(archive.read("ag41-witness-status.json"))
                require(status["complete"] is True
                        and status["retained_bytes"] == archive.getinfo("ag41-witness.log").file_size
                        and min(status["source_bytes"], 1048576) == archive.getinfo("native.log").file_size,
                        "Incomplete AG4.1 witness")
                require(archive.getinfo("remaining-artifacts.log").file_size == 0, "AG2 cleanup incomplete")
                evidence["ag2_remaining_artifacts_bytes"] = 0
        except (BadZipFile, KeyError, RuntimeError, ValueError, TypeError) as error:
            raise AttemptError("Invalid or incomplete AG2 archive") from error
    if any(j["name"].startswith("AG2 Chromium") for j in report["jobs"]):
        require("ag2_remaining_artifacts_bytes" in evidence, "Missing current AG2 qualification artifact")
    return evidence


def integration_evidence(host, api, report, current, candidate, save):
    """Export the verified integration inputs missing from the read-only head checkout."""
    evidence = report["evidence"]
    base, master = report["approved_base"], report["base"]
    # hosted() verified both Git objects against these exact ordered parents and tree.
    evidence["integrations"] = {
        role: dict(sha=oid, parents=[master, report["head"]], tree=report["integration_tree"])
        for role, oid in (("tested", report["integration"]), ("current", current))
    }
    if base == master:
        require(report["integration_tree"] == report["head_tree"], "Unexpected change to the tested integration")
        return
    require(host.baseline()[0] == master and not git(host.worker, host.canonical, "merge-base",
            "--is-ancestor", base, master, check=False)[0], "Cannot establish intervening master changes")
    # Use the canonical Git objects rather than a potentially truncated GitHub comparison.
    diff = ("diff", "--no-renames", "--no-ext-diff", "--no-textconv")
    stats = git(host.worker, host.canonical, *diff, "--numstat", "-z", base, master, "--")[1]
    patch = git(host.worker, host.canonical, *diff, "--binary", "--full-index", base, master, "--")[1]
    paths = {path for _, _, path in candidate["changed_files"]}

    def entries(tree):
        data, _ = api.get(f"/git/trees/{tree}?recursive=1")
        require(data["sha"] == tree and not data["truncated"], "Incomplete Git tree for integration review")
        remote = {row["path"]: dict(mode=row["mode"], sha=row["sha"]) for row in data["tree"] if row["path"] in paths}
        local = {}
        for row in git(host.worker, host.canonical, "ls-tree", "-rz", tree)[1].split(b"\0"):
            if row:
                meta, name = row.decode().split("\t", 1)
                if name in paths:
                    mode, _, oid = meta.split()
                    local[name] = dict(mode=mode, sha=oid)
        require(remote == local, "GitHub reviewed file or mode differs from the verified Git tree")
        return remote

    merged, conflicts = integration_tree(host, base, master, report["head_tree"])
    require(not conflicts and merged == report["integration_tree"], "Tested tree differs from local Git integration")
    reviewed, integrated = entries(report["head_tree"]), entries(merged)
    preserved = {path: entry for path, entry in reviewed.items() if integrated.get(path) == entry}
    evidence["master_changes"] = dict(
        approved_base=base, master=master, numstat=[row.split("\t", 2) for row in stats.decode().split("\0") if row],
        patch=save("master.patch", patch), preserved_files=preserved)
    if reviewed != integrated:
        evidence["master_changes"].update(reviewed_files=reviewed, integrated_files=integrated)
    evidence["files"][evidence["master_changes"]["patch"]] = sha(patch)


class StaleIntegration(AttemptError):
    def __init__(self, run):
        super().__init__("Actions tested the previous integration")
        self.run = run


def observed_conclusion(item):
    result = item.get("conclusion")
    return result if result in ("success", "failure", "cancelled", "neutral", "skipped", "stale",
                                "timed_out", "action_required", "startup_failure") else None


def execution_order(current, previous):
    if current["run"] == previous["run"]:
        old = previous.get("attempt")
        return (current["attempt"] > old) - (current["attempt"] < old) if type(old) is int else 0
    sequence, old = current.get("run_number"), previous.get("run_number")
    if type(sequence) is int and type(old) is int:
        return (sequence > old) - (sequence < old)
    return None


def hosted(api, public, pr, policy, *, stale_runs=(), previous=None, refresh=None, metadata_only=False,
           execution=None, admit_completed=None, reviewed=None, invalidate=None,
           replacement=None, advance_replacement=None):
    """Return None while pending. Verify the configured workflow and its required checks."""
    head, base = pr["head"]["sha"], pr["base"]["sha"]
    require(pr["base"]["ref"] == policy["base_branch"], "Unexpected qualification branch")
    integration = pr.get("merge_commit_sha")
    require(pr.get("mergeable") is not False, "Resolve the integration conflict with the owner")
    if (not integration or pr.get("mergeable") is None) and not (reviewed or replacement):
        return None
    observation = {} if reviewed else None
    runs = runs_for_head(api, pr, policy, observation=observation)
    if not runs or runs[0]["id"] in stale_runs:
        return None
    run = runs[0]
    links = run["pull_requests"]
    if links and not any(p["number"] == pr["number"] and p["base"]["sha"] == base
                         and p["head"]["sha"] == head for p in links):
        return None
    current = dict(workflow_id=run["workflow_id"], run=run["id"], attempt=run["run_attempt"],
                   run_number=run.get("run_number"), check_suite=run["check_suite_id"], head=head, base=base,
                   integration=integration, status=run["status"], conclusion=observed_conclusion(run))
    require(all(type(current[k]) is int and current[k] > 0 for k in ("run", "attempt", "check_suite")),
            "Invalid Actions execution identity")
    if execution is not None:
        execution.update(current)

    def compare(prior):
        order = execution_order(current, prior)
        if order is not None:
            return order
        if any(other["id"] == prior["run"] for other in runs[1:]):
            return 1  # The workflow's descending run list includes the reviewed run.
        original, _ = api.get(f'/actions/runs/{prior["run"]}')
        if original.get("id") != prior["run"] or original.get("workflow_id") != current["workflow_id"]:
            return None
        return execution_order(current, dict(prior, run_number=original.get("run_number")))

    if replacement and replacement["head"] == head and replacement["base"] == base:
        order = compare(replacement)
        if order is None or order < 0 or order == 0 and replacement.get("require_newer"):
            return None
        if order > 0:
            advance_replacement(current)
    checks = artifacts = None
    if reviewed:
        order = compare(reviewed)
        if order is None or order < 0:
            return None
        if (current["run"] != reviewed["run"] or order > 0 or current["status"] != "completed"
                or current["conclusion"] not in (None, "success")
                or "check_suite" in reviewed and current["check_suite"] != reviewed["check_suite"]):
            invalidate("Hosted CI execution superseded or contradicted readiness", current, replacement=order > 0)
            return None
        if current["conclusion"] == "success" and integration and pr.get("mergeable") is not None:
            contradiction, checks, artifacts = readiness_metadata(api, public, pr, policy, runs, stale_runs, reviewed)
            if contradiction:
                invalidate(contradiction, current, retry_ready=contradiction == ARTIFACT_CHANGED)
                return None
            if checks is None or artifacts is None:
                return None
        if current["conclusion"] is None or not observation["complete"]:
            return None
    if (run["status"] != "completed" or not run.get("conclusion") or not integration
            or pr.get("mergeable") is None):
        return None

    def finish():
        report = completed_hosted(api, public, pr, policy, runs, stale_runs, previous, refresh, metadata_only,
                                  checks=checks, artifacts=artifacts)
        if report and execution is not None:
            execution["verified"] = dict(completed_execution(report), run_number=current["run_number"])
        return report

    return admit_completed("verify completed hosted CI", finish) if admit_completed else finish()


def current_checks(public, head, runs, stale_runs, policy, *, reviewed_ids=None):
    checks, complete = observed_page(public, f"/commits/{head}/check-runs?filter=latest", "check_runs")
    if reviewed_ids is None:
        require(complete, "Incomplete GitHub evidence: check_runs")
        reviewed_ids = set()
    else:
        recognized = [row for row in checks if isinstance(row, dict) and type(row.get("id")) is int
                      and isinstance(row.get("head_sha"), str) and OID.fullmatch(row["head_sha"])
                      and isinstance(row.get("name"), str)
                      and isinstance(row.get("app"), dict) and type(row["app"].get("id")) is int
                      and isinstance(row.get("check_suite"), dict) and type(row["check_suite"].get("id")) is int
                      and row.get("status") in ("queued", "in_progress", "completed", "waiting", "requested", "pending")]
        complete = complete and len(recognized) == len(checks)
        checks = recognized
    stale_suites = {r["check_suite_id"] for r in runs if r["id"] in stale_runs} - {runs[0]["check_suite_id"]}
    return [c for c in checks if c["app"]["id"] != policy["actions_app"] or c["id"] in reviewed_ids
            or c["check_suite"]["id"] not in stale_suites], complete


ARTIFACT_CHANGED = "Hosted artifact identity changed after independent review"


def observed_artifacts(rows):
    for row in rows:
        owner = row.get("workflow_run") if isinstance(row, dict) else None
        if (isinstance(owner, dict) and type(owner.get("id")) is int
                and isinstance(owner.get("head_sha"), str) and OID.fullmatch(owner["head_sha"])
                and row.get("expired") is False and type(row.get("size_in_bytes")) is int and row["size_in_bytes"] > 0
                and isinstance(row.get("name"), str) and type(row.get("id")) is int and row["id"] >= 0
                and isinstance(row.get("digest"), str) and re.fullmatch(r"sha256:[0-9a-f]{64}", row["digest"])):
            yield [row["name"], row["id"], row["digest"]], (owner["id"], owner["head_sha"])


def applicable_artifact(name, run, integration, reference):
    attempt = run["run_attempt"]
    return name.endswith(f"-{integration}-{attempt}") or (
        reference and name == f'css-instrumented-{run["id"]}-{attempt}-{integration}')


def conflicting_artifact(name, run, integration, reference):
    attempt = run["run_attempt"]
    return not applicable_artifact(name, run, integration, reference) and (
        re.search(rf"-[0-9a-f]{{40}}-{attempt}$", name)
        or reference and name.startswith(f'css-instrumented-{run["id"]}-{attempt}-'))


def artifact_identities(rows):
    # Keep one small fingerprint per row. The original names, IDs and
    # SHA-256 values remain in the protected hosted report.
    return [[row[1], sha(json.dumps(row).encode())] for row in rows]


def job_identity(name, result):
    return sha(json.dumps([name, result]).encode())


def readiness_identities(report):
    return dict(artifact_identities=artifact_identities(report.get("artifacts", ())),
                job_identities=[[job["id"], job_identity(job["name"], job["result"])] for job in report["jobs"]])


def readiness_metadata(api, public, pr, policy, runs, stale_runs, reviewed):
    head, base = pr["head"]["sha"], pr["base"]["sha"]
    merge = pr["merge_commit_sha"]
    if merge != reviewed.get("test_merge", reviewed.get("integration")) and reviewed.get("integration_tree"):
        obj, _ = api.get("/git/commits/" + merge)
        if obj["sha"] == merge and ([p["sha"] for p in obj["parents"]] != [base, head]
                                    or obj["tree"]["sha"] != reviewed["integration_tree"]):
            return "Hosted integration identity changed after independent review", None, None
    run = runs[0]
    required = reviewed.get("required_checks", ())
    jobs = dict(reviewed.get("job_identities", ()))
    checks, checks_complete = current_checks(public, head, runs, stale_runs, policy,
                                             reviewed_ids={job for _, _, job in required} | jobs.keys())
    for context, app, job in required:
        found = 0
        for check in checks:
            matches = check["head_sha"] == head and check["name"] == context and app in (None, -1, check["app"]["id"])
            wrong_suite = (context == policy["required_check"] and check["app"]["id"] == policy["actions_app"]
                           and check["check_suite"]["id"] != run["check_suite_id"])
            if (check["id"] == job and not matches or matches and (
                    check["id"] != job or check["status"] != "completed"
                    or observed_conclusion(check) not in (None, "success") or wrong_suite)):
                return "Hosted required check changed after independent review", None, None
            found += matches and check.get("conclusion") == "success"
        checks_complete = checks_complete and found == 1
    for check in checks:
        if check["id"] in jobs:
            result = observed_conclusion(check)
            # Completed hosted reports permit success or explicitly allowed skipped
            # jobs. Either stored outcome can confirm a name when the live result is unavailable.
            results = (result,) if result is not None else ("success", "skipped")
            if (check["head_sha"] != head or check["app"]["id"] != policy["actions_app"]
                    or check["check_suite"]["id"] != run["check_suite_id"] or check["status"] != "completed"
                    or all(job_identity(check["name"], outcome) != jobs[check["id"]] for outcome in results)):
                return "Hosted qualification job changed after independent review", None, None
    rows, complete = observed_page(api, f'/actions/runs/{run["id"]}/artifacts', "artifacts")
    owner = (run["id"], head)
    observed = list(observed_artifacts(rows))
    artifacts = sorted(row for row, bound in observed if bound == owner)
    expected = Counter(map(tuple, reviewed.get("artifact_identities", ())))
    reviewed_ids = {row[0] for row in expected}
    if any(row[1] in reviewed_ids and bound != owner for row, bound in observed):
        return ARTIFACT_CHANGED, None, None
    if tested_integration := reviewed.get("integration"):
        reference = policy["qualification"] == "borrowser"
        prefix = "ci-1458-integration-" if reference else "holy-integration-"
        suffix = f'-{run["run_attempt"]}'
        for name, _, _ in artifacts:
            if (name.startswith(prefix) and name.endswith(suffix)
                    and OID.fullmatch(tested := name[len(prefix):-len(suffix)])
                    and tested != tested_integration):
                return "Hosted tested integration changed after independent review", None, None
            if conflicting_artifact(name, run, tested_integration, reference):
                return ARTIFACT_CHANGED, None, None
        if "artifact_identities" in reviewed:
            applicable = (row for row in artifacts if row[1] in reviewed_ids
                          or applicable_artifact(row[0], run, tested_integration, reference))
            current = Counter(map(tuple, artifact_identities(applicable)))
            if current.keys() - expected.keys():
                return ARTIFACT_CHANGED, None, None
            if current != expected:
                # Missing or repeated identical rows give no new identity to
                # compare. A complete report is still required for new readiness.
                return None, checks, None
    return None, checks if checks_complete else None, artifacts if complete else None


def completed_hosted(api, public, pr, policy, runs, stale_runs, previous, refresh, metadata_only,
                     *, checks=None, artifacts=None):
    head, base = pr["head"]["sha"], pr["base"]["sha"]
    integration = pr["merge_commit_sha"]
    reference = policy["qualification"] == "borrowser"
    guard_prefix = "ci-1458-integration-" if reference else "holy-integration-"
    tree = commit(api, integration, parents=[base, head])
    run = runs[0]
    links = run["pull_requests"]
    rid, attempt = run["id"], run["run_attempt"]
    jobs = page(api, f"/actions/runs/{rid}/attempts/{attempt}/jobs", "jobs")
    require(jobs and all(j["run_id"] == rid and j["run_attempt"] == attempt and j["head_sha"] == head
                         and j["head_branch"] == run["head_branch"] for j in jobs),
            "Missing or mismatched Actions jobs")
    report = dict(pr=pr["number"], url=pr["html_url"], branch=pr["head"]["ref"], head=head,
                  base=base, target=pr["base"]["ref"], integration=integration, integration_tree=tree, run=rid, attempt=attempt,
                  workflow_id=run["workflow_id"], check_suite=run["check_suite_id"],
                  workflow=run["path"], run_url=run["html_url"], conclusion=run["conclusion"],
                  jobs=[dict(id=j["id"], name=j["name"], result=j["conclusion"], labels=j.get("labels"),
                             steps=[[s["name"], s["conclusion"]] for s in j.get("steps") or []]) for j in jobs])
    if not reference:
        report["provenance_job"] = policy["required_check"]
    if not links or run["conclusion"] == "success":
        if checks is None:
            checks, _ = current_checks(public, head, runs, stale_runs, policy)
        required = [c for c in checks if c["head_sha"] == head and c["name"] == policy["required_check"]
                    and c["app"]["id"] == policy["actions_app"]]
        if not required or any(c["status"] != "completed" for c in required):
            return None
        require(len(required) == 1 and required[0]["check_suite"]["id"] == run["check_suite_id"]
                and [j["id"] for j in jobs if j["name"] == policy["required_check"]] == [required[0]["id"]],
                "Required check belongs to a different Actions suite, job or attempt")
        if artifacts is None:
            rows = page(api, f"/actions/runs/{rid}/artifacts", "artifacts")
            artifacts = sorted(row for row, owner in observed_artifacts(rows) if owner == (rid, head))
        # PR links can already show a newer base than the checkout used by Actions.
        guards = [name for name, *_ in artifacts if name.startswith(guard_prefix)
                  and name.endswith(f"-{attempt}")]
        if (previous and previous != integration and guards == [f"{guard_prefix}{previous}-{attempt}"]
                and not any(integration in name for name, *_ in artifacts)):
            raise StaleIntegration(rid)
        if run["conclusion"] == "success":
            # Reopening a PR can regenerate its test merge after the event was queued.
            # Bind the report and downloads to the actual checkout, even on later polls.
            require(len(guards) == 1, "Missing integration evidence or ambiguous integration artifacts")
            tested = guards[0].removeprefix(guard_prefix).removesuffix(f"-{attempt}")
            require(OID.fullmatch(tested), "Invalid tested integration identity")
            if tested != integration:
                report["integration"] = integration = tested
        report["artifacts"] = [row for row in artifacts if applicable_artifact(row[0], run, integration, reference)]
        require(report["artifacts"], "Missing integration evidence for this Actions run and attempt")
        require(not any(conflicting_artifact(name, run, integration, reference) for name, _, _ in artifacts),
                "Conflicting integration evidence for this Actions attempt")
        if integration != pr["merge_commit_sha"]:
            # A reopen can race master before the first hosted report exists.
            # Only classify an older, independently reproducible merge as stale.
            if refresh and not previous:
                host, record = refresh
                obj, _ = api.get("/git/commits/" + integration)
                parents = [p["sha"] for p in obj["parents"]]
                require(obj["sha"] == integration and len(parents) == 2 and parents[1] == head
                        and OID.fullmatch(parents[0]), COMMIT_CHANGED)
                old = parents[0]
                if old != base:
                    host.applicable_base(record["approved"], old, record=record)
                    host.applicable_base(record["approved"], base, old, record=record)
                    for tip, expected in ((old, obj["tree"]["sha"]), (base, tree)):
                        merged, conflicts = integration_tree(host, record["base"], tip, record["publication"]["tree"])
                        require(not conflicts and merged == expected, COMMIT_CHANGED)
                    raise StaleIntegration(rid)
                require(obj["tree"]["sha"] == tree, COMMIT_CHANGED)
            else:
                commit(api, integration, tree, [base, head])
    if run["conclusion"] != "success":
        return report
    passed = {j["name"]: j["id"] for j in jobs if j["conclusion"] == "success"}
    if reference:
        require(len(passed) >= 21 and {"Source and provenance", "Streaming guard (exact PR head)",
                "Streaming guard (integration)", "CI qualification", policy["required_check"]} <= passed.keys()
                and all(j["conclusion"] == "success" or (j["name"] == "AG4 native Linux proxy cleanup timing"
                        and j["conclusion"] == "skipped") for j in jobs),
                "Missing successful Borrowser CI prerequisites or final gates")
        for job, step in (("CI qualification", "Require every qualification job to succeed"),
                          (policy["required_check"], "Preserve required Rust status"),
                          ("Streaming guard (exact PR head)", "Qualify streaming guard on exact PR head")):
            require(any(j["name"] == job and [step, "success"] in j["steps"] for j in report["jobs"]),
                    "Missing required step: " + step)
    else:
        require(policy["required_check"] in passed and all(j["conclusion"] == "success" for j in jobs),
                "All configured workflow jobs must pass")
    rules = [check for rule in api.pages("/rules/branches/" + policy["base_branch"]) if rule["type"] == "required_status_checks"
             for check in rule["parameters"]["required_status_checks"]]
    require(any(c["context"] == policy["required_check"] and c.get("integration_id") == policy["actions_app"]
                for c in rules), "Repository required check policy changed")
    report["required"] = []
    for rule in rules:
        found = [c for c in checks if c["name"] == rule["context"] and c["head_sha"] == head
                 and rule.get("integration_id") in (None, -1, c["app"]["id"])]
        if not found or any(c["status"] != "completed" for c in found):
            return None
        require(len(found) == 1 and found[0]["conclusion"] == "success"
                and (rule["context"] != policy["required_check"] or found[0]["id"] == passed[rule["context"]]),
                "Required check failed or belongs to a different Actions attempt")
        report["required"].append([rule, found[0]["id"]])
    prefixes = ("aj9-debug-", "aj9-release-", "aj10-debug-", "aj10-release-", "css-instrumented-",
                "ci-1458-head-", guard_prefix) if reference else (guard_prefix,)
    for prefix in prefixes:
        require(any(name.startswith(prefix) for name, *_ in report["artifacts"]),
                "Missing integration evidence: " + prefix)
    if not metadata_only:
        discussion(api, pr, report)
    return report


def completed_execution(report):
    verification = {key: report.get(key) for key in ("jobs", "required", "artifacts")}
    return {key: report[key] for key in ("workflow_id", "run", "attempt", "check_suite", "head", "base",
                                         "integration", "integration_tree")} | {
        "verification": sha(json.dumps(verification, sort_keys=True).encode()),
        "required_checks": [[rule["context"], rule.get("integration_id"), job]
                            for rule, job in report.get("required", ())],
    }


def discussion(api, pr, report, limit=EVIDENCE_LIMIT):
    if report["conclusion"] != "success":
        return
    available = limit
    for endpoint in ("reviews", "comments", "discussion"):
        path = f'/pulls/{pr["number"]}/{endpoint}' if endpoint != "discussion" else f'/issues/{pr["number"]}/comments'
        rows = []
        for comment in api.pages(path):
            row = [comment["id"], comment["user"]["login"], comment.get("state"), comment.get("path"),
                   comment.get("body")]
            available -= 128 + sum(len(item) * 4 for item in row if isinstance(item, str))
            if available < 0:
                raise BoundedLimit("Hosted discussion exceeds the protected report envelope")
            rows.append(row)
        report[endpoint] = rows
