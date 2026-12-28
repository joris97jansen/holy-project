# Borrowser engineering rules

Treat Borrowser as a production Rust browser engine. CSS owns parsing, cascade
and computation of styles. Layout consumes computed styles and owns layout
structures. Paint consumes layout and visual data. Browser/page orchestration
owns invalidation and retained artifacts. Debug snapshots are internal
regression contracts. Preserve source, spec and supported-subset boundaries.

Use the existing intake, test selector, architecture review and review packet
skills for their recorded stages. Check WHATWG, CSSWG, IETF or Unicode sources
when a normative requirement matters. Distinguish specification requirements,
actual implementation and deliberate support gaps. Include
`docs/engine-feature-gap-tracker.md` in the exact plan when a capability gap or
fallback changes. Do not use the tracker to narrow a requirement or waive a
regression.

Use a deterministic regression to reproduce the failure where feasible, and
verify that affected tests and fixtures actually ran after the correction.
Select deterministic L1 targeted evidence, L2 subsystem/integration/conformance,
L3 real-runtime smoke where appropriate, and L4 hosted/full evidence by risk.
For Rust changes require formatting, warnings-denied Clippy on affected targets,
and affected package tests including integration and golden fixtures. Check
downstream consumers and feature combinations where relevant. Use the profile's
reference argv for CSS work as applicable, and preserve the configured hosted
CI gates. Prefer hosted broad and specialized lanes. Justify and independently
review any equivalent coverage; a lib-only run or a screenshot cannot replace
required integration or semantic evidence. Use the test selector's AWS
reference to plan and audit explicitly authorized bounded operations and verify
cleanup. The trusted operator handles credentials and any live execution.

Milestone planning is a separate read-only task. Sequence independently useful,
testable issues by real dependencies. Keep implementation phases within an
issue. GitHub milestone or issue writes require their own owner authorization.
