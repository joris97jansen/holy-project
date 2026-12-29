# Borrowser engineering rules

Treat Borrowser as a production Rust browser engine. CSS owns parsing, cascade
and computation of styles. Layout consumes computed styles and owns layout
structures. Paint consumes layout and visual data. Browser/page orchestration
owns invalidation and retained artifacts. Debug snapshots are internal
regression contracts.

Check the applicable WHATWG, CSSWG, IETF or Unicode specification when
normative behavior matters. Distinguish specification requirements, actual
implementation and supported gaps. Update
`docs/engine-feature-gap-tracker.md` when a capability gap or fallback changes.

Select L1 targeted regression, L2 subsystem or conformance, L3 runtime smoke
and L4 full or hosted evidence by risk. For Rust changes require formatting,
warnings-denied Clippy on affected targets and affected package tests,
including integration and golden fixtures. Check downstream consumers and
feature combinations where relevant. Use the profile's reference commands as
applicable and the project's current CI contract for any hosted checks. Verify
that expected tests actually ran. Manual browser tests and screenshots
supplement deterministic regression evidence.

Use the bundled intake, test selector, architecture review and review packet
skills. Use the current Borrowser contract and separate owner authorization for
any credential-dependent operation.
