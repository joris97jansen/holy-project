# Borrowser engineering rules

Apply the [shared methodology](ENGINEERING.md) and
[Borrowser profile](../profiles/borrowser.toml). Treat Borrowser as a
production Rust browser engine. Fix defects in the owning subsystem. Reject
demo-only behavior, fixture-specific branches, hardcoded test answers,
temporary shortcuts and silent degradation.

## Specifications and ownership

When behavior is normative, cite the applicable section and version of the
WHATWG, CSSWG, IETF, Unicode or other relevant specification. Distinguish the
requirement, Borrowser's supported subset and observed behavior in other
engines. Trace inputs, failures and downstream consumers across these boundaries.

- CSS owns parsing, cascade and computed style.
- Layout consumes computed style and owns layout structures.
- Paint consumes layout and visual data and produces paint output.
- Browser and page orchestration own runtime invalidation and retained artifacts.
- Debug snapshots are internal regression contracts. Keep them out of public APIs.

Preserve deterministic behavior and established contracts. Document new engine
concepts. Account for hostile input, resource limits, cancellation and relevant
platform differences. Avoid speculative abstractions and unnecessary dependencies.

## Feature gaps

Update `docs/engine-feature-gap-tracker.md` in Borrowser when a relevant gap or
fallback is discovered or changes. Distinguish existing unrelated limits from
new out-of-scope capabilities. Neither should block unrelated work. Investigate
missing prerequisites and resolve them within scope or report the blocker.
A tracker entry cannot satisfy an acceptance criterion or excuse an incorrect
implementation.

## Evidence

Use the [intake skill](skills/borrowser-issue-intake-v2/SKILL.md) and
[test selector](skills/borrowser-test-selector-v2/SKILL.md) before editing.
Select checks by risk using current Borrowser contracts. The profile's CSS
examples cover only one package. Back behavior changes with deterministic
regressions. Manual inspection and screenshots are supplementary. Obtain
separate owner authorization for any credential-dependent operation.

Use the [architecture review](skills/borrowser-architecture-review-v2/SKILL.md)
and [review packet](skills/borrowser-review-packet-v2/SKILL.md) skills to
assess and present the final changes.
