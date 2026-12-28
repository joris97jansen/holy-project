---
name: borrowser-review-packet-v2
description: Produce a complete auditable Borrowser candidate/source/validation packet for independent review, or verify exact approved contents for draft publication and committed PR qualification.
---

# Candidate evidence and publication

Choose PACKET (default, read-only) or VERIFY (read-only PR evidence). A PUBLICATION request prepares evidence for the isolated publisher; it never writes. The issue's approved intake/plan and current source identities in the thread are the contract. Never treat an agent review verdict as authorization. Never create AI files in the repository. Prefer concise evidence plus full diff/manifest artifacts over verbose restatements.

## Packet: inspect the complete candidate
- Record issue/milestone, configured branch policy, approved full base SHA, HEAD, local and supplied remote-ref evidence, and worktree/index/untracked state. Identify branch commits relative to pinned base; inspect staged/unstaged changes, all intended new files, deletions/renames, executable/file modes, symlinks and submodule entries where applicable. Plain `git diff` misses untracked and already-committed work. Use actual Git inventory and file content, e.g. `git status --porcelain=v1 -uall`, `git diff --binary --full-index <approved-base>`, `git diff --cached`, `git ls-files --stage` and explicit reads of untracked contents; quote paths safely, use NUL-delimited machine parsing when needed. Check ignored/generated files only when intentionally part of scope; never leak secrets. Preserve unrelated work and explicitly identify excluded changes. Distinguish actual staged content from working-tree bytes if they differ; request trusted evidence or operator resolution if identity remains ambiguous.
- Create a reproducible identity for the *intended final candidate* against the approved base: exact sorted path inventory, add/modify/delete status, baseline and intended final Git modes, content hashes (or Git blob identity) of all included files, deleted paths and any special entries. Use an unambiguous canonical manifest with a stated hash algorithm and encoding; include manifest fingerprint, exact base and branch. Capture actual full reviewable diffs including binary metadata and new-file contents (or provide equivalent file access); record how to reproduce the identity. Where Git clean filters or attributes transform bytes, verify staged blob content matches the approved intended Git content, not just raw worktree hashes. Do not invent a tree or commit SHA for an uncommitted candidate. If an actual staged tree already exists, distinguish it from the proposed candidate. Read-only packet mode must not stage or alter Git index/worktree; if exporting packet artifacts is needed, use an approved private path outside the repo, otherwise report inline. No unrelated or sensitive files in exports.
- If another reviewer cannot access source, identify exact missing files/ranges and provide them before claiming completeness. A self-report or SHA alone is not proof of code quality. Any candidate identity change invalidates candidate approval. Obtain fresh independent approval and reuse earlier evidence only when the reviewer independently justifies its applicability.

## Packet output
1. Issue/milestone, source identity and complete grouped changed-file inventory (actual affected engine subsystems, docs, tests/tooling); distinguish approved/excluded changes.
2. Concise behavior/data-flow and ownership rationale; acceptance-criterion-to-code/test mapping, invariants and deliberate exclusions. Include material differences from approved plan and approval status.
3. Evidence: actual diff/new files or accessible artifact locations, reproducible manifest/fingerprint, source and contract references.
4. Four-level validation from `$borrowser-test-selector-v2`: exact commands, outcomes, platform/features, baseline and actual native/hosted evidence; AWS requirement, live operation and verified cleanup or unresolved recovery as applicable. State missing, failed, skipped and pending checks truthfully. Record docs/contracts and feature-gap tracker status. Include unresolved risks and Codex architecture-review verdict.
5. Local readiness recommendation (not owner approval), blockers/questions and concise proposed commit message.

## Draft publication or reviewed update
Return the approved plan, base, candidate inventory (including new files,
deletions, modes and symlinks), paths and qualification evidence to the trusted
HS17 publisher. The publisher independently reconciles the authorized branch,
index and exact content before committing. Stop on drift or unrelated changes.
HS17 verifies parent/tree, remote head, target base and one draft PR before
collecting hosted evidence. No agent stages, commits, pushes, changes PR state,
merges, enables auto-merge, deletes a branch or closes an issue.

## PR verification
Reconcile approved candidate and committed contents (including modes), branch/upstream, PR ID/head/tree/base, live configured target and exact CI tested SHA/integration base using supplied HS17 evidence. Inspect required checks and relevant reviews; distinguish feature head from synthetic merge/tested source and separate stale, skipped, failed, cancelled and pending checks. Verify acceptance and docs/test/cleanup evidence and report unverified limitations. Report drift or missing evidence to HS17 and require renewed qualification for an affected identity or integration. The agent reports findings only. HS17 owns authorized publication and readiness. Only the human owner merges.
