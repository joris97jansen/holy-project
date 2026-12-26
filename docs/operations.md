# Operations

## Run the queue

1. Check `./holy status` and `./holy queue`. Resolve any hold before resuming. Use `./holy config diff` to verify the intended deployment.
2. Select an open issue with clear acceptance criteria. Check prerequisites and existing PRs. Apply the GitHub label `holy-server-ready`. Run `./holy approve 123` with its number and confirm the displayed authorization once.
3. When workers are already healthy and admissions are open, no further start command is needed. Otherwise follow the startup sequence below. Check `./holy inspect 123` before disconnecting.
4. Review the non-draft PR, source and current checks on GitHub. Only the configured owner merges. Wait for automatic acceptance, linked issue closure and slot release. A second PR may return to draft for integration requalification.

## Start stopped workers

With admissions paused, a verified configuration and no unresolved hold, start one service at a time from the admin shell. With two workflows start the peer first, since starting the primary also requests the peer. Check that the peer stays active and its journal shows no startup failure before starting the primary. With one workflow only the primary remains running.

```sh
sudo systemctl start holy-hs5-peer.service
systemctl is-active holy-hs5-peer.service
sudo systemctl start holy-hs5.service
systemctl is-active holy-hs5.service holy-hs5-peer.service
```

On the controller verify `./holy status`. After checking both workers, the queue, grants and absence of a hold, run `./holy resume`. Verify status again.

## Change the installation

An upgrade is separate from controller recovery. Keep the previous reviewed source, inventory, target and revision information retrievable.

1. With the new checkout on the controller, export `INVENTORY`. Run `make check`, `./holy config validate`, `./holy config show` and `./holy config diff`. Review the changes **before** replacing programs.
2. Let outstanding issues finish and close. Check for queued approvals, draft reconciliation, active attempts, pending decisions and manual reservations. Wait for an idle checkpoint without unresolved bindings. Run `./holy pause --stop` and confirm both services are inactive and the ledger is paused.
3. For program, unit or target setting changes run `make hs5` once. Skip this step for definition-only changes. When upgrading from the original single-project installation, the new loader requires the new definitions. Proceed directly to activation. Do not query or run old definitions with new programs.
4. Use `./holy config apply --revision "$SOURCE"` with the reviewed **source** digest. Check `./holy config show`, `./holy config diff`, `./holy health` and `./holy status` against your records. Verify GitHub access, storage, backup freshness, ChatGPT models and allowance. Confirm the account's automatic reload setting separately.
5. On failure keep both workers stopped. A definitions-only rollback uses `./holy config rollback --revision "$OLD_SOURCE"` with a compatible installed runtime and settings. A runtime downgrade needs its matching reviewed programs and settings. Never restore an older ledger to roll back code. Start the workers only after verification.

When introducing a new runtime or managed Codex policy alongside a model change, first validate, apply and verify a reviewed fallback model configuration with the new runtime and policy. Save its source digest, then apply the desired model revision while the workers are still stopped. This registers a compatible rollback for model changes. After rolling back, verify the revision, account access and worker state before resuming. Exit idle manual Codex clients before upgrading the speed policy so their next launch or resume loads the updated requirements.

### Verify effective worker settings

1. Use `./holy config validate --check-models` for the controller catalog check and `./holy health` for the server catalog check at the stopped, idle checkpoint. These checks cover entitlement and allowance without running a turn. Local regression fixtures check the worker launch and protocol structure.
2. After owner authorization and activation, use the next eligible genuine issue. Verify both services in `./holy status`. In `./holy inspect ISSUE`, use attempt `slot` to identify the service, with slot 0 for `holy-hs5.service` and slot 1 for `holy-hs5-peer.service`. On each slot, check `model_history` for both roles and for `thread_open` values of `start` and `resume`. Those submissions pass a native thread check for the approved model, reasoning effort and Standard tier before starting a turn. If an issue lands on one slot, use the next independently authorized issue on the other slot and keep that slot pending in the meantime.
3. Use the engineering account's protected `.codex/sessions` or `.codex/archived_sessions` JSONL, matched by the thread UUID from inspection. In the parent rollout, find the specialist start activity for that turn. Compare its reported model and effort with the parent submission and use its child thread UUID to locate the child's rollout. Verify the parent ID in the child's metadata and check its `thread_settings_applied` record for `thread_settings.service_tier` where present. Specialist start activity reports model and effort. If the child tier is unavailable, record Standard as inferred from the verified parent tier, inherited configuration and disabled tier overrides. Inspect native records privately and retain only the relevant settings and evidence references. Leave specialist execution pending if the genuine issue required no delegation.

`model_history` shows the settings recorded at individual native submissions and the configuration revision bound to each submission. A continuation or migration can produce multiple revisions within an attempt. Older submissions without settings are unavailable through inspection. Consult the corresponding archived reviewed configuration and private target records if retained, or report the gap.

For the usage comparison, record elapsed time, turns per role, correction cycles, qualification results and the final independent verdict from existing inspection and review evidence. Compare available Codex usage readings with similar completed issues and record any missing measurements or unrelated account activity. Use genuine work for this comparison.

## Investigate a stop

Check `./holy logs 123`, `./holy inspect 123` and, if offered, `./holy question 123`. On the admin connection inspect `sudo journalctl -u holy-hs5.service -u holy-hs5-peer.service -n 50` and `systemctl show holy-hs5.service holy-hs5-peer.service -p ActiveState -p ControlGroup`. Keep output private. Identify remaining processes before recovery. Never kill unidentified tasks or clear a hold to force progress.

This example reads the first workflow artifact on the admin connection. Substitute the actual issue number, attempt number and recorded filename.

```sh
sudo -n /usr/bin/python3 -I /usr/local/lib/holy-hs5/holy-hs5.py evidence 123 1 workflow-1.json
```

The dispatcher checks session history and source bindings before replay. Missing evidence, changed authorization or an uncertain writer can block progress. Use the [CLI](cli.md) only for the actual pending decision.

### Recover an unchanged candidate after the qualification temporary-directory fix

This continuation applies to an unpublished, completed autonomous implementation review with evidence blockers, one failed approved command, a complete qualification manifest and remaining execution time. An earlier same-tree requalification or compatible continuation can remain in the history. Use the protected evidence reader above to verify the review, candidate manifest, patch and command logs. Confirm the failure was caused by the old qualification environment and check for other failures or missing suites. Use the **zero-based** position in the approved command list.

Before a recovery rollout, verify the reviewed runtime on isolated native AMD64 Linux with pinned Codex 0.175.0, Rust 1.92.0, the effective checks-only policy and both unit bind layouts. Verify private executable scratch, Cargo’s separate build and test environments, isolated TCP loopback and Unix socket pairs. The coordinator exports regular and executable source files with modes 0644 and 0755. Verify the engineering UID cannot modify, replace, delete, rename or chmod these originals, and that tests can mutate their own copies with the inherited modes. Standalone Unix sockets remain restricted. Confirm the approved workload’s actual socket requirements before executing it.

1. From the independently reviewed recovery checkout, run `./holy config validate --continue-qualification "$ATTEMPT" "$REVIEW_SHA256" "$FAILED_INDEX"`. Review and save the displayed activation request and installer arguments privately. They bind the exact current grant, review, candidate, approved command, remaining budgets and registered configuration to the new source digest. Verify both role settings and the target with `./holy config show`. The recovered workflow keeps its registered model selection, speed, definitions and restrictions. Recompute the source digest for this checkout, even if a model rollout already has a reviewed source digest.
2. With separate owner authorization for installation and the rerun, use `./holy pause --stop`. Confirm that both services are stopped, manual sessions are closed, the hold is clear and no other work or pending approvals require the old runtime. Run `./holy config apply --revision "$RECOVERY_SOURCE" --continue-qualification "$ATTEMPT" "$REVIEW_SHA256" "$FAILED_INDEX"`. Compare the displayed request to the reviewed one and confirm the explicit full rerun. Holy installs with the services stopped, stages the retained definitions, binds the new revision and records the recovery authorization. The attempt stays blocked. An Astra-bound attempt keeps both Astra roles and their reasoning settings.
3. Keep admissions paused. Verify the revision and the recovery authorization with `./holy config show`, `./holy inspect ISSUE` and `./holy health`. Use the stopped-worker procedure above. Queue only the probe with `./holy retry "$ISSUE" --qualification-recovery "$ATTEMPT" preflight` and resume admissions after checking the queue. The original worker verifies the mount and policy, pinned tools, scratch permissions, socket capabilities and the Cargo runner using a dependency-free fixture that copies and mutates a scratch file. The retained commands and Codex conversations stay idle. Inspect the result. If the probe fails or is interrupted, investigate the reason before explicitly requesting another preflight. Preflight uses time from the existing budgets.
4. With a matching `ready` result, use `./holy retry "$ISSUE" --qualification-recovery "$ATTEMPT" execute` and confirm the single full rerun. The worker repeats the probes and revalidates the configuration, source, index and evidence before consuming the reservation. A mismatch or interruption before consumption requires a fresh preflight. An interruption after consumption or any failed approved command leaves the attempt blocked and preserves the evidence.
5. Compare the old and new candidate manifests and logs through the evidence reader. Confirm the same source, index and patch, all commands exactly once in the new manifest, and the actual status and test suites for each command. Confirm any fixture, CLI integration or other suites previously skipped by an early failure ran. Keep the original receipts with their original environment. The full rerun produces a separate manifest because the new test-process environment affects the run as a whole. Success goes to a read-only report and the original independent reviewer. Architecture, hosted checks, premerge review and owner merge still apply.
6. If installation or activation fails, keep both workers stopped. Before recording the reservation, verify the ledger checkpoint, retained evidence, eligibility and installed program and policy digests against the saved request. If the reviewed runtime and policies are already installed, run only `make hs5 "$REVIEWED_STAGE_ARG"` with the exact saved `stage` Make argument and commissioned inventory. Retained staging verifies the requested source and complete archived tree. It can replace an empty, unregistered destination left by an interrupted installation. Use the saved `install` argument only if the runtime installation still needs completion. Submit the saved `activation` JSON through the existing admin mechanism below after staging succeeds. If the checkpoint, generation or policy changed, stop for independent review. A replay after reservation is rejected. After activation, any rollback must use a supported transition that preserves the new protected binding. An ordinary configuration rollback cannot clear it. Preserve all retained evidence and use the idle rollout and rollback procedure once the attempt is resolved.

```sh
sudo -n systemd-run --pipe --wait --collect --quiet --slice="user-$(id -u holy-engineer).slice" \
  /usr/bin/python3 -I /usr/local/lib/holy-hs5/holy-hs5.py activate < "$REVIEWED_ACTIVATION_JSON"
```

For a completed failed infrastructure recovery, inspect the latest failed manifest and all its receipts. Obtain a fresh independent review that identifies the infrastructure cause, the exact failed manifest digest and the proposed runtime source digest. Save the review privately. Supply its SHA-256 and the exact failed manifest SHA-256 to both validation and apply:

```sh
./holy config validate --continue-qualification "$ATTEMPT" "$REVIEW_SHA256" "$FAILED_INDEX" \
  --after-failed-recovery "$FAILED_MANIFEST_SHA256" "$INFRA_REVIEW_SHA256"
```

`REVIEW_SHA256` still names the original independent implementation review. `FAILED_INDEX` names the failed command in the latest completed run. Run `config apply --revision` with the exact newly reviewed source and the same options. By typing the displayed `attest and requalify` confirmation, the owner attests that the review identified by `INFRA_REVIEW_SHA256` is a genuine independent infrastructure review covering the exact failed manifest and proposed runtime source shown in the request. The prior authorization, manifest and logs remain in the protected history. An interrupted or incomplete rerun is ineligible for this continuation. Each newly registered correction requires a fresh preflight and an explicit execution authorization. Use the sequential worker startup procedure whenever both services were stopped.

### Recover a completed planning review

1. Use the controller that matches the installed runtime to inspect the original attempt. On a predecessor without the review summary, use its existing protected evidence reader to confirm the review digest and findings. Check the grant, configuration and remaining budgets. Specify only the evidence needed by that review.
2. If the attempt is bound to the predecessor runtime, run `holy config validate --continue-plan-review ATTEMPT REVIEW_SHA256` from the reviewed checkout. Save the displayed install and stage arguments and activation request privately. Review the new program source digest against the reviewed checkout. Allow incompatible work and pending grants to resolve before the owner-authorized maintenance window.
3. After the owner authorizes installation, pause and stop both workers using the normal procedure. Run `holy config apply --revision SOURCE --continue-plan-review ATTEMPT REVIEW_SHA256` and confirm the exact binding. This installs only the dispatcher programs, stages the retained definitions, and binds the still-blocked attempt to the new revision. Verify the binding, effective role settings and service health.
4. With separate owner authorization for the recovery, use `holy retry ISSUE --review-recovery ATTEMPT REVIEW_SHA256` with the relevant selectors. Resume admissions through the normal procedure if paused. The original worker verifies the pinned source and the actual qualification capabilities before the independent reviewer reassesses the plan. If the reviewer requests an in-scope revision, the original planner corrects it within the remaining budget.
5. Inspect the new receipts and review outcome. A failed retained collection can offer one `--review-evidence-recheck ATTEMPT REVIEW_SHA256` after the underlying condition has changed. An unresolved native turn, changed grant, incompatible runtime, or failed integrity check requires its own disposition. A new review can still block the plan.

After an interrupted program copy, leave the workers stopped and compare the protected checkpoint and active symlink with the saved request. The program-only preflight accepts installed bytes from either reviewed program set when the original binding remains active. Run the exact saved install argument to finish copying, the saved stage argument to stage the retained definitions, and the saved activation request through the administrative command above. If activation has already bound the attempt, inspect the installed configuration before taking further action. Restore the exact previous installation only while the ledger still has its original compatible binding. After activation, any rollback must preserve the new binding and understand the recorded evidence and native turn schema. Keep workers stopped and use a reviewed forward fix when the older runtime cannot read the checkpoint. Preserve the ledger and its evidence throughout.

## Resource and storage checks

The reference policy allows two workflows, two implementation slots and one local qualification. Shared limits default to 150% CPU, 2304 MiB memory pressure, 2816 MiB maximum and zero swap. Intensive execution requires 3072 MiB available host RAM and sufficient capacity in the worker and ancestor cgroups. Infrastructure verification requires 20 GiB encrypted free space and a healthy backup no older than 90 minutes. Defaults are ten cumulative hours of implementation and review, six hours of local qualification and five-minute polling. Correction limits are in [config.toml](../workflow/config.toml).

Use `holy status` and `holy inspect ISSUE` to identify a deferred operation. For a prolonged wait, use `holy health` to distinguish low host memory, current cgroup headroom, pressure, another workload's claim, or a configuration incompatibility. Existing work can continue through bounded operations where eligible. Resource waiting alone leaves execution and correction budgets intact. Prolonged waits and recovery events are retained in private dispatcher state and can appear in the private worker journal. Public issue and PR updates follow the existing publication rules.

For an authorized reboot, first drain the queue, pause and stop workers and close engineering sessions. Record the backup timer state. For a scheduled installation run `sudo systemctl disable --now holy-backup.timer` and let any backup in progress finish. Stopping an enabled timer alone can let it fire before manual unlock on the next boot. Verify console access, recovery keys and the exact device. Unmount `/srv/engineering` before closing the mapping.

After boot, verify the recorded volume and LUKS UUID, then on the admin connection use the recorded numeric ID.

```sh
sudo cryptsetup open "/dev/disk/by-id/scsi-0HC_Volume_${VOLUME_ID}" holy-engineering
sudo mount /srv/engineering
sudo /usr/local/bin/holy-engineering-shell --check
```

Confirm the mounted filesystem UUID matches the inventory and the engineering login works. Restore the previously enabled schedule with `sudo systemctl enable --now holy-backup.timer`. Check the timer and a fresh successful snapshot before starting either worker. See [recovery](recovery.md) for missing or damaged storage.
