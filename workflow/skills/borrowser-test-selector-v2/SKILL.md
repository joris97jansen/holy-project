---
name: borrowser-test-selector-v2
description: Select, execute when authorized, or audit risk-based Borrowser validation (L1–L4). Prefer fast local feedback and complete source-bound GitHub Actions qualification; use local heavy tests and disposable AWS Chromium conformance only when justified and authorized.
---

# Borrowser validation — CI-first

**Select coverage by risk; select execution location independently.** Local tests provide fast development feedback. GitHub Actions is the default environment for expensive, repeatable qualification. A draft PR is a qualification candidate, not a fully qualified or merge-approved change. Moving a check to CI must not reduce its coverage or acceptance criteria.

Choose mode:
- **SELECT:** read-only selection/planning; no builds, test execution, workflow triggers or mutations.
- **EXECUTE:** run only the approved checks in their approved environments and at the authorized workflow stage.
- **AUDIT:** inspect actual source, runs, logs and artifacts; no reruns or mutations without authority.

This skill does not authorize staging, commits, pushes, PR creation, workflow dispatch, paid runners, new tooling installations, AWS operations or merge. The active approved plan and owner authorization govern. If an existing plan explicitly requires heavy local work, propose a reviewed placement change rather than silently moving or waiving it.

## 1. Select and place validation

Inspect the issue, acceptance criteria, actual diff, `Cargo.toml`, crate features, `Cargo.lock`, `Makefile`, `.github/workflows/`, fixtures and relevant `docs/` (including `docs/conformance/` and `docs/engine-feature-gap-tracker.md`). Resolve current commands and actual platform requirements; do not assume historical workflow names, toolchains or coverage remain valid.

At planning, map every acceptance criterion and changed invariant to concrete evidence. For each selected check record:

| Requirement / invariant | Level | Exact command or workflow/job | Environment / source context | Required gate / pass criterion |
|---|---|---|---|---|
| ... | L1–L4 | ... | Local / hosted / AWS | Before draft / before merge / optional |

Include features, test inventory/fixtures, required platforms, relevant resource/time bounds and N/A rationale. Inspect actual hosted job commands, triggers, matrices, feature combinations, artifacts and required status/qualification barriers. Map applicable `make ci` constituents and other required checks to existing hosted coverage; identical purpose is not proof of equivalent coverage. Reuse existing lanes first. If a required check has no suitable hosted lane, propose the smallest durable workflow/script/test change during planning; get scope approval before implementing it. Do not automatically create a job or a new issue for every test.

## 2. Four validation levels

### L1 — Targeted regression (local first; hosted confirmation)

During implementation run the smallest meaningful affected tests, focused compilation/checks and formatting/lint where useful. Prefer `cargo test -p <actual-package> <test-filter> --locked` with the relevant features and a warm build cache. Use `cargo fmt --all -- --check` for Rust formatting where applicable. Do not automatically build or lint the entire workspace. Where a targeted build itself is expensive or unavailable, explicitly assign it to hosted qualification and report the local gap before draft approval.

Add independently justified regressions (red on old behavior and green on corrected behavior where feasible). A compilation failure or zero selected tests is not a valid red proof. Confirm expected tests actually ran, including feature variants and parameter rows where material. Cover relevant positive, invalid, boundary and adversarial cases:
- HTML/DOM/encoding: chunk boundaries, EOF, malformed input, state transitions, document mode, node identity/order, diagnostics and limits.
- URL/fetch/network: parse/resolve/serialize, origin/base semantics, redirects, framing, typed failures, cancellation, timeouts, bounds and disposal.
- CSS/layout/paint/input: grammar, cascade/inheritance, invalidation, geometry, ordering, coordinate spaces, deterministic semantic/debug snapshots; not screenshots alone.
- Rust: ownership/lifetimes, checked arithmetic, bounded work/buffers, errors, unsafe/FFI, concurrency and feature/platform assumptions. Use deterministic clocks/fakes where appropriate; do not replace a required integration boundary with a mock.

### L2 — Subsystem / integration / conformance (hosted first for broad lanes)

Run a narrow affected subsystem check locally only when it provides useful immediate feedback. Defer complete affected suites, workspace test/build/Clippy matrices, large corpus/regression suites, generated-data checks and broad conformance to GitHub Actions by default.

Resolve existing targets such as `make test`, `make build`, `make lint-html5`, HTML5 parser/runtime/DOM/patch/WPT lanes, `make html-entities-check`, CSS corpus/fuzz/regression/perf/alloc guards, `make conformance-ci`, `make conformance-extended`, `make conformance-addressing`, `make conformance-networking` and `make test-ag4` from actual source. Not every example is required for every issue. Preserve all applicable existing regression and dependency checks.

Read `docs/conformance/` before cross-engine comparisons. Use deterministic fixtures, authored expectations and relevant normative requirements; reference-engine output alone is not normative correctness. Preserve AG2 pinned Chromium capture, AG8 reviewed suite membership, schema/provenance/projection and selection contracts. Use hosted native Chromium where supported. Networking/addressing expectations may be required without matching Chromium coverage. Unsupported, XFAIL and INCOMPLETE are not individual passes; apply the existing suite policy without hiding their counts or meanings.

### L3 — Runtime smoke / actual workers (hosted first)

When runtime or visible behavior changes, prefer deterministic real-worker, loopback/local-file, headless or production executable probes in CI. Assert semantic outputs, failure behavior and cleanup, not merely a successful launch. Qualify the actual runtime/release profile when required; `cargo test --release` alone does not prove production `panic=abort` behavior.

Use a focused native local smoke (`make run`, `make run-workspace`, `make run-example` where applicable) for interactive debugging or when the required host/device behavior cannot be exercised by CI. Record exact input, configuration, result and limits. Live websites/screenshots are supplemental only. Explain N/A for non-runtime changes.

### L4 — Full / optimized / specialized qualification (hosted by default)

**Do not routinely run full `make ci` locally, either before or after committing.** It remains a useful reproduction/diagnostic command, not a universal draft-publication gate. Use existing source-qualified GitHub Actions jobs for full workspace checks, release builds/probes, dependency/history gates, feature and OS matrices, extended conformance, allocation/performance qualification and expensive fuzz campaigns. Use an appropriate supported native runner for platform-specific claims; Linux results do not establish macOS/Windows-specific behavior.

For fuzzing, distinguish deterministic regression/corpus replay, ordinary execution smokes and coverage-instrumented qualification. Require actual instrumentation evidence for an instrumented claim. For performance, use comparable baseline/candidate sources, hardware/runner, toolchain, features and inputs; preserve existing thresholds, repeated samples where justified and noise limitations. Separate functional performance guards from benchmark attribution. Do not claim equivalence from an unexplained measurement or a non-reproduced trigger alone.

Keep mandatory pre-merge qualification bounded. Longer campaigns may use scheduled/manual workflows when appropriate; if required for this issue, obtain and review the exact candidate's results before merge. A scheduled run on another commit or a benchmark-only build cannot satisfy a runtime or comparative performance requirement.

## 3. Execution gates

**Before draft publication:** complete the approved fast local checks, inspect actual changed files and reconcile findings. Report local results and remaining required hosted checks separately. Return the exact unstaged/uncommitted candidate and accessible changed-file evidence for independent implementation/architecture review. Expensive checks assigned to hosted CI are NOT RUN (planned hosted), not local failures or a reason by themselves to prohibit a draft. Unresolved source blockers or failed mandatory pre-draft checks still block publication.

**After independent approval and owner publication authorization:** stage/commit/push only the reviewed candidate and create/update its approved draft PR. Use the normal approved PR-triggered workflows. A history/committed-input check that cannot run on an unstaged candidate belongs in committed hosted qualification; never bypass it or require an unauthorized commit to satisfy it. Manual dispatch, additional runs and workflow changes require their applicable authorization. A workflow that cannot run on the proposed ref or lacks required coverage is a gap to resolve, not a PASS.

**Hosted qualification:** confirm each planned mandatory lane is actually executed on the required source. Verify run/job/attempt, head/base and integration SHA/tree, workflow revision, toolchain/features/runner, required step outcomes, test inventories and artifacts. Read actual current required checks and fail-closed qualification barriers. An integration checkout is not an exact-head run; equal source trees can establish equivalent source bytes, but do not erase commit/history or environment differences. Verify the required source context for each claim. Preserve existing mandatory jobs and make any new required lane fail closed; missing artifacts, zero tests, skipped required steps, cancellations and timeouts cannot be green evidence.

**Before merge:** require completed and accepted mandatory checks on the exact current head and applicable current base/integration. Recheck drift and review findings. A pending check blocks merge, not an otherwise authorized draft. Reuse still-applicable passing evidence with an explicit source/coverage rationale; material changes invalidate affected evidence, including changes to tests or qualification tooling. Keep the PR draft until the owner authorizes the next stage; merge only with separate explicit permission. An inherited failure is not an automatic waiver; any allowed waiver requires an explicit owner decision and recorded rationale.

## 4. Execution discipline

- Local heavy execution is exceptional: require a concrete uncovered platform/semantic requirement, a bounded failure reproduction or another documented reason why hosted evidence is insufficient. State commands, why local, expected time/storage, isolation and cleanup before seeking approval. Never fall back to full local CI merely because hosted CI is slow, queued or temporarily unavailable. Do not install private/global toolchains, duplicate huge caches or create disposable checkouts by default.
- The coordinator is the sole writer and owner of test operations. `regression_reviewer` and other specialists inspect read-only; no overlapping local builds or live operations by subagents. Hosted independent jobs may run in parallel with isolated resources; serialize allocator-sensitive and comparative performance work where interference matters.
- Protect user work, corpora, caches and credentials. Use approved isolated baseline checkouts/exports only where needed; record exact source and any test-only overlay separately. Bound CPU/time/memory/storage as applicable, preserve actual exit codes through logging, retain original failures, and verify cleanup of owned resources. Do not delete shared caches or owner files without specific permission.
- Diagnose source failures versus inherited failures, infrastructure failures and missing evidence. Fix only approved scope; rerun affected checks on the final candidate and re-review material diffs before updating the same draft. Do not loosen limits/timeouts, suppress tests, trim suites or bless changed expectations to obtain green results. No surprise retries.

## 5. AWS disposable conformance (AG4 and later)

At intake state expected cloud impact; at plan return `AWS: REQUIRED / OPTIONAL / NOT NEEDED`, with rationale. Ordinary GitHub-hosted CI is not a live AG4 operation. Prefer credential-free hosted authored-expectation/native Chromium lanes where sufficient. AG4 is an optional remote Chromium reference backend, not general-purpose build/test compute. Keep its actual capture/comparison phase boundary and current contracts.

If live AWS is proposed, read [AWS conformance and recovery](references/aws-conformance.md) and current `docs/conformance/ag4-disposable-aws-chromium-runner.md`. Specify exact documented operations/fixture IDs/count, account/region/config, source/bundle, cost/time bounds and cleanup/recovery. Ask the owner to authenticate locally when needed:

```sh
aws sso login --profile borrowser
```

Authentication is not provisioning approval. Only the coordinator may execute specifically authorized operations after preflight; no automatic shared-stack deployment or retries. Use the documented secure local credential handoff; never assume `AWS_PROFILE` is forwarded or transfer owner SSO credentials to CI. Moving the AG4 controller/credentials into hosted CI requires separately reviewed architecture and explicit authorization. Finish or recover cleanup on success, failure, cancellation or expiry, verify disposal and preserve shared prerequisites. Unresolved cleanup is a blocker.

## 6. Evidence and result

Report one concise L1–L4 table: requirement, environment, command/features or workflow/job, exact tested source, result/count and evidence reference. Use `PASS / FAIL / NOT RUN / PENDING / SKIPPED / BLOCKED` (and actual conformance categories where applicable). Distinguish planned hosted work from a submitted/running workflow. Never invent test executions or claim a literal `make ci` PASS from constituent results.

Prefer direct GitHub run/job/artifact links and digests for hosted evidence; retain original logs, tool/input identities and cleanup receipts as needed. Do not download, duplicate or nest large archives solely for reporting. Use `$borrowser-review-packet-v2` for exact candidate identity and accessible changed-file evidence, plus local or otherwise inaccessible evidence that the independent reviewer actually needs. A local filesystem path alone is not accessible evidence. Keep secrets/private operator state out of logs and packets. Report AWS authorization, operation, capture, comparison and verified cleanup separately.

Conclude `REVIEW-READY (local/source review; hosted qualification outstanding)` / `INSUFFICIENT` / `BLOCKED` before publication, and `MERGE-READY` / `NOT READY` / `PENDING` / `BLOCKED` at the final gate. Identify A (confirmed blocker), B (material uncertainty), C (optional later work), and the next required action. Do not claim full qualification at draft approval or merge readiness while mandatory evidence is outstanding. Update engine docs/feature-gap tracker only with authorized changes and justified status.
