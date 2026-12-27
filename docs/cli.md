# Holy CLI

Run `./holy --help` from the checkout using Python 3.11 or later. Run `./holy config apply --help` for the exact continuation argument formats. SSH uses the private `holy-admin` alias in batch mode. Load the admin key first. Treat operator output as private.

## Everyday operations

| Command | Effect |
| --- | --- |
| `./holy status` | Workers, pause, hold, backlog and latest issue states |
| `./holy queue` | Latest queue and attempt dispositions |
| `./holy inspect 123` | Stage, blocker, sanitized findings, applicable evidence, budgets, configuration, and next action |
| `./holy logs 123` | Selected events, turn outcomes and evidence references |
| `./holy approve 123` | Read the issue and review the pinned grant. Type `approve 123` once to authorize it. |
| `./holy question 123` | Verify and display a supported pending owner decision |
| `./holy answer 123` | Enter and confirm a response against that decision |
| `./holy pause` | Pause admissions. An active command may still be running. |
| `./holy pause --stop` | Pause and stop both services. Use at an idle checkpoint. |
| `./holy resume` | Clear the hold, resume admissions and start the primary service. Check the hold and queue first. |
| `./holy health` | Inspect infrastructure, backup and repository access. Use stopped idle workers for the account and model probe. |

`status` lists current resource waits in `resources`. `queue` remains a JSON mapping from issue to a short summary. `inspect ISSUE` shows the operation, first and last deferral, count, elapsed time, applicable demand, and next supported action in `resources`. The `next_at` timestamp is the earliest scheduled retry and survives a worker restart. A prolonged wait is flagged after an hour and at least three scheduled denials. A recoverable resource wait retries automatically. An incompatible profile or hard limit is identified as a configuration problem. `health` shows host memory, worker and shared limits where available, and separate infrastructure and workload results.

## Exceptional decisions

After fixing a qualification environment, use `./holy answer 123 --requalify "$TREE"` with the exact tree shown by `./holy question 123`. This requires a blocked independent implementation review with an owner question, B findings only among mandatory findings, and a failed check. Holy reruns the approved commands once on the same source, keeps earlier logs and requests a read-only implementation report followed by independent review. This uses the remaining time without reserving a correction. Any failed mandatory check still blocks approval.

For an eligible completed planning review, use `./holy retry ISSUE --review-recovery ATTEMPT REVIEW_SHA256 --prerequisite REFERENCE --qualification-environment`. Supply only the evidence selectors relevant to the retained review. Repeat `--prerequisite` for another same-repository issue number or exact milestone issue identifier. The command displays the exact reservation before confirmation. `holy inspect` reports the result and identifies a supported recheck after a failed collection. Retained review recovery and the unchanged-candidate qualification rerun have separate eligibility checks.

The inspection summary labels superseded observations and retains their protected receipt references. It offers `holy question` when the dispatcher verifies the owner decision, including eligible exhausted correction budgets. An unavailable decision status means eligibility could not be verified.

Ordinary expiry before the first writable turn is handled automatically. Inspect shows when Holy will refresh the measurements and seek fresh independent approval. After repairing a failed qualification check or reconciling a changed runner, use the `--review-evidence-recheck` action shown by `holy inspect` for an eligible dispatcher stop. Holy preserves the prior review and failed receipt, collects fresh runner evidence once, and requires a new independent review before implementation.

`inspect` identifies the stage, role and `blocker_class`. For capability requests,
`requested_capabilities` shows each applicable requirement for the current plan and command families.
`unresolved_capabilities` lists the ones still missing a verified observation. A replacement plan
can therefore show an unverified or failed capability alongside a successful historical receipt.
The evidence list preserves the receipt references and their applicability. Check the review
findings alongside the measurements.
`recovery_operation` identifies queued evidence collection or checkpoint continuation.
`checkpoint_recovery` shows the last recovery outcome and the attempts used within its limit.
`next_reassessment_at` is the scheduled time when one exists. Resource and prerequisite
waits use the existing polling workers. Follow `next_action` when Holy reports that an
operator is required. Only `owner_decision_required` identifies an owner decision.

`./holy withdraw 123` removes the approval. `./holy cancel 123` requests cancellation of active work. Neither is a cleanup command. Keep the candidate and investigate first.

`./holy retry 123` requests only a supported, reconciled retry within existing authority. It does not repair ambiguous evidence. An explicit policy denial requires external resolution. Only for a legitimately resolved, eligible read-only turn use `./holy retry 123 --resolved-turn UUID` with the exact native ID and the prompted confirmation. Never replay a denied turn to test access.

The CLI offers extensions only for eligible checkpoints. For example, `./holy answer 123 --extend-corrections 1` requests an additional correction. Use `--extend-implementation SECONDS` or `--extend-qualification SECONDS` only when explicitly authorizing more time and the checkpoint permits it. The CLI shows the allocation before confirmation. `--amend-path` and `--amend-command` are limited to the specific plan decisions described by `./holy answer --help`. Never include a credential in an answer.

## Configuration

| Command | Effect |
| --- | --- |
| `./holy config validate` | Validate local definitions and the private target offline and display the selected roles |
| `./holy config validate --check-models` | Check local ChatGPT allowance and all configured role and issue override combinations without running a turn |
| `./holy config show` | Read the installed revision, manifest and active TOML |
| `./holy config diff` | Compare configured source and program hashes with local files |
| `./holy config apply --revision "$SOURCE"` | Stage a reviewed source via Ansible and activate under the dispatcher lock |
| `./holy config rollback --revision "$OLD_SOURCE"` | Reactivate a registered compatible revision |
| `./holy codex --role reviewer` | Start local read-only Codex using [linked definitions](workflow.md#optional-local-codex-use) |

Use [the idle procedure](operations.md#change-the-installation) for a normal rollout. The `--continue-*`, `--retain-policy` and `--migrate-policy` options exist for explicitly reviewed matching checkpoints. They are unnecessary for installing a controller. Never guess a digest or use them to bypass a live binding.
