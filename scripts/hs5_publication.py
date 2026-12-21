"""Borrowser GitHub operations for WorkflowV2. Only the dispatcher calls these."""
from base64 import b64encode
from io import BytesIO
import json
import re
import time
from urllib.parse import urlencode
from zipfile import BadZipFile, ZipFile

from hs5_runtime import AttemptError, EVIDENCE_LIMIT, git, sha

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
    def raw(*args):
        return git(host.worker, record["workspace"], *args)[1]

    tree = candidate["source_tree"]
    delta = raw("diff-tree", "-r", "--raw", "--no-abbrev", "--no-renames", "-z",
                record["base_tree"], tree).split(b"\0")
    entries = []
    for header, name in zip(delta[::2][:-1], delta[1::2], strict=True):
        before, after, _, blob, status = header.decode().lstrip(":").split()
        path = name.decode()
        require(not path.startswith(".github/workflows/") and status in ("A", "M", "D", "T"),
                "Publication would change workflows or an unsupported Git entry")
        if status != "D":
            data = raw("cat-file", "blob", blob)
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
        authorized()
        target = create_commit(host, api, record, candidate, parents, policy)
        pub["target"] = target
        pub.setdefault("commits", []).append(target)
        host.ledger.update(record, publication=pub)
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
                host.ledger.update(record, publication=pub)
            require(time.time() - pub["head_wait"] < 60 * policy["ci_timeout_minutes"],
                    "Draft head did not converge with the published ref")
            return False
        verify_pr(pr, project, record, expected)
        return True

    matches = list(api.pages("/pulls?" + urlencode({"head": project["repository"].split("/")[0] + ":" + branch, "state": "all"})))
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
        scope = "\n".join(f"- `{path}` (+{plus}/-{minus})" for plus, minus, path in candidate["changed_files"]
                          if re.fullmatch(r"[a-zA-Z0-9._/-]+", path))
        pr, _ = api.request("POST", "/pulls", dict(head=branch, base=project["base_branch"], draft=True,
            title=f'#{issue} {record["approved"]["slug"].replace("-", " ")}',
            body=f"Closes #{issue}\n\n## Scope\n\n{scope[:4000]}\n\n"
                 f"{marker(record)} Independent source review passed. Hosted CI pending."))
    pr = api.get(f'/pulls/{pr["number"]}')[0]
    if not visible(pr, target):
        return
    require(api.get(ref)[0]["object"]["sha"] == target, "Issue branch moved before checkpoint")
    if matches:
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
    host.ledger.update(record, **checkpoint)
    progress(api, pr, record, f"Local qualification and independent reviews passed for {target}. Hosted CI pending.")


def page(api, path, key):
    result, link = api.get(path + ("&" if "?" in path else "?") + "per_page=100")
    require('rel="next"' not in link and result["total_count"] == len(result[key]),
            "Incomplete GitHub evidence: " + key)
    return result[key]


def runs_for_head(api, pr, policy):
    head = pr["head"]["sha"]
    runs = page(api, f"/actions/workflows/{policy['workflow']}/runs?event=pull_request&head_sha={head}", "workflow_runs")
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


def hosted(api, public, pr, policy, *, stale_runs=(), previous=None, refresh=None):
    """Return None while pending. Verify the configured workflow and its required checks."""
    head, base = pr["head"]["sha"], pr["base"]["sha"]
    reference = policy["qualification"] == "borrowser"
    guard_prefix = "ci-1458-integration-" if reference else "holy-integration-"
    require(pr["base"]["ref"] == policy["base_branch"], "Unexpected qualification branch")
    integration = pr.get("merge_commit_sha")
    require(pr.get("mergeable") is not False, "Resolve the integration conflict with the owner")
    if not integration or pr.get("mergeable") is None:
        return None
    runs = runs_for_head(api, pr, policy)
    if not runs or runs[0]["id"] in stale_runs or runs[0]["status"] != "completed":
        return None
    tree = commit(api, integration, parents=[base, head])
    run = runs[0]
    # GitHub can omit PR links even on a genuine pull_request run. Never
    # override a conflicting link or fall back to an older successful run.
    links = run["pull_requests"]
    if links and not any(p["number"] == pr["number"] and p["base"]["sha"] == base
                         and p["head"]["sha"] == head for p in links):
        return None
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
        checks = page(public, f"/commits/{head}/check-runs?filter=latest", "check_runs")
        # GitHub can return a latest check per suite for the same unchanged head.
        # Only discard suites explicitly superseded for this PR and workflow.
        stale_suites = {r["check_suite_id"] for r in runs if r["id"] in stale_runs} - {run["check_suite_id"]}
        checks = [c for c in checks if c["app"]["id"] != policy["actions_app"]
                  or c["check_suite"]["id"] not in stale_suites]
        required = [c for c in checks if c["head_sha"] == head and c["name"] == policy["required_check"]
                    and c["app"]["id"] == policy["actions_app"]]
        if not required or any(c["status"] != "completed" for c in required):
            return None
        require(len(required) == 1 and required[0]["check_suite"]["id"] == run["check_suite_id"]
                and [j["id"] for j in jobs if j["name"] == policy["required_check"]] == [required[0]["id"]],
                "Required check belongs to a different Actions suite, job or attempt")
        rows = page(api, f"/actions/runs/{rid}/artifacts", "artifacts")
        artifacts = sorted([a["name"], a["id"], a["digest"]] for a in rows
            if a["workflow_run"]["id"] == rid and a["workflow_run"]["head_sha"] == head
            and not a["expired"] and a["size_in_bytes"] > 0
            and re.fullmatch(r"sha256:[0-9a-f]{64}", a.get("digest") or ""))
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
        report["artifacts"] = [row for row in artifacts if row[0].endswith(f"-{integration}-{attempt}")
                               or (reference and row[0] == f"css-instrumented-{rid}-{attempt}-{integration}")]
        require(report["artifacts"], "Missing integration evidence for this Actions run and attempt")
        require(not any((re.search(rf"-[0-9a-f]{{40}}-{attempt}$", row[0])
                         or (reference and row[0].startswith(f"css-instrumented-{rid}-{attempt}-")))
                        and row not in report["artifacts"] for row in artifacts),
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
    for endpoint in ("reviews", "comments", "discussion"):
        path = f'/pulls/{pr["number"]}/{endpoint}' if endpoint != "discussion" else f'/issues/{pr["number"]}/comments'
        report[endpoint] = [[c["id"], c["user"]["login"], c.get("state"), c.get("path"), c.get("body")]
                            for c in api.pages(path)]
    return report
