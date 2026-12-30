# Working on Holy

- Holy maintains engineering methodology, reusable instructions, skills and
  project settings for local T3 Code development. Read the issue and the
  [current capabilities](README.md#what-is-here) before editing.
- Keep the repository small. Implement only the current issue. Prefer deletion
  and plain configuration. Avoid over-engineering, speculative features,
  duplicate instructions and custom frameworks.
- Do not reimplement T3 Code execution, conversations, communication,
  checkpoints, concurrency or recovery. Use native Git, GitHub, provider
  and operating system capabilities. Resolve routine decisions autonomously.
  If a native capability falls short, demonstrate the limitation and propose
  the smallest solution before expanding scope.
- Keep [shared methodology](workflow/ENGINEERING.md) separate from project rules.
  Preserve independent review, production engineering standards and meaningful
  regression coverage when simplifying assets.
- Work on one ordinary, visible feature branch in the existing checkout.
  Preserve unrelated changes. Avoid hidden implementation directories,
  additional worktrees and alternative clones.
- Follow [Security](SECURITY.md). Leave personal configuration and credentials
  alone. Run [local checks](CONTRIBUTING.md#local-checks), inspect the full
  diff including new files and report limitations. Leave publication and
  merging to the owner.
