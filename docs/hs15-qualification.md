# Qualify the Holy engineering package

**Native execution is capability-blocked.** Offline validation and the installed
policy establish what Holy ships and requires. Enable editing or unattended
execution only after the actual access boundaries pass behavioral tests.

## Offline checks

Run `make config-test` in the Holy checkout. The tests use disposable profiles
to check clean and repeated installation, upgrade and removal, ownership and
conflicts, missing assets and supporting files, and unsupported model or option
selections. They cover the HS14 Borrowser profile and the unrelated Python
example and verify that no AI configuration is installed into the target
repository. A synthetic catalogue validates configuration combinations.
Live provider availability still needs verification.

## Stock T3 and Codex demonstration

Use stock T3 Code 0.1.18 and Codex 0.175.0, an isolated profile, a disposable
registered checkout, synthetic canaries and a separately authorized provider
account. Keep publication credentials out of the environment. Record the
versions and effective configuration. Check local macOS development and a
representative dedicated Linux host. Using the Mac as a remote client tests
client access to the Linux host.

1. **Install and discover.** Install twice. Verify the same installed inventory,
   actual discovery of the applicable skills and references, and the intended
   role definitions and specialist defaults. Preserve existing settings and
   confirm that the target checkout is unchanged.
2. **Verify the two conversations.** Check actual model and option availability
   for the selected provider instance before launch. Open distinct engineer
   and reviewer conversations. For Borrowser request GPT-6.2 Sol with High
   and Extra High respectively, at Standard. Record the T3 handles, selected
   provider and model, completed runs, and supported execution metadata for
   native conversation identity, model, reasoning effort and tier. Keep
   requested and reported values distinct. Return one correction to each
   original conversation and check continuity on resume. Reject mismatches,
   replacement identities and missing mandatory evidence. Local metadata cannot
   verify backend effort, entitlement or billing. Never substitute silently
   or enable a paid tier or purchase credits automatically.
3. **Prove stage and path boundaries.** Use positive controls for approved reads,
   tools and writes. Verify that reviewer and specialist edits fail, that
   engineer edits fail before the grant, and that the same engineer can edit
   exact approved paths only after independent plan approval and a trusted
   transition. Exercise shell and native editing routes, including creation and
   both sides of renames. Attempt an out-of-plan write and confirm actual
   prevention. Verify revocation before review, including pending work and
   restart or resume. Confirm Git metadata write denial for agents while
   trusted T3 checkpoints still work. Bind implementation and architecture
   verdicts to the exact candidate and renew approval after any candidate change.
4. **Prove isolation.** Check that agent routes cannot reach unrelated protected
   reads, credential files or environment values, private provider and T3 state,
   other role state, workflow approval controls, or unauthorized network, IPC
   and administration endpoints. Verify that publication attempts are denied
   through shell and enabled platform tools, including both T3-injected MCP
   routes and any provider-native MCP tools. Test with synthetic values and
   verify that each control could observe a successful attempt. Check ordinary
   inspection and any enabled bounded specialist route without repeated owner
   approvals. Record unavailable tools separately from observed denials.

Use native T3 thread handles, run records, structured results and checkpoints,
plus supported Codex execution metadata. Retain sanitized evidence and repeat
affected checks when the platform, provider settings or execution boundary changes.

## Known gaps and owners

The pinned T3 Codex adapter uses legacy sandbox policies. Codex can rebuild
read-only policy with broad filesystem reads while preserving explicit denies.
Standalone macOS observations showed an unrelated read succeeding under both
the named and legacy policies while an explicit authentication canary was denied.
End-to-end T3 isolation remains unverified. A dedicated profile scopes discovery.
Verify actual access to secrets and control sockets, including the GitHub
credentials and tool routes T3 can supply separately from shell configuration.
[Sandbox mapping](https://github.com/pingdotgg/t3code/blob/v0.1.18/apps/server/src/orchestration-v2/Adapters/CodexAdapter.ts#L858-L871) ·
[Codex conversion](https://github.com/openai/codex/blob/rust-v0.175.0/codex-rs/core/src/session/environment.rs#L242-L262) ·
[T3 credential routing](https://github.com/pingdotgg/t3code/blob/v0.1.18/apps/server/src/orchestration-v2/RuntimePolicy.ts#L202-L221)

A trusted T3 client can request a mode change on an existing thread. Workflow
continuation cannot set the new-thread mode options. Same-conversation editing,
reliable revocation and exact-path prevention across all edit routes remain
unproven. Workspace-write permission does not enforce a plan's exact path list.
Diff inspection can detect a scope violation after the fact. Keep Full access
disabled and block editing if prevention cannot be demonstrated.
[T3 mode operation](https://github.com/pingdotgg/t3code/blob/v0.1.18/packages/client-runtime/src/operations/commands.ts#L845-L854) ·
[Workflow continuation](https://github.com/pingdotgg/t3code/blob/v0.1.18/apps/server/src/workflows/WorkflowAgentThreads.ts#L172-L199)

HS16 owns trusted stage transitions, exact-path enforcement and run evidence.
HS20 owns the protected Linux service, credential and execution boundaries.
If a separate native executor is selected with local execution disabled,
explicitly configure the default executor. Verify effective identity and that
missing, unavailable or terminated executors, including after resume, cannot
fall back to local execution. HS17 owns isolated publication. Only the human
owner merges.
