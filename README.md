# Holy

Holy keeps the engineering instructions and project settings for local
development with T3 Code in Git. The first target is macOS on Apple Silicon.
Borrowser, a Rust browser engine, is the reference project.

## What is here

- The [engineering methodology](workflow/ENGINEERING.md) defines how the
  [engineer and independent reviewer](workflow/config.toml) take an issue
  from intake to owner review in two persistent conversations.
- The [Borrowser rules](workflow/BORROWSER.md) and [four skills](workflow/skills/)
  cover browser standards, planning, test selection, architecture and review.
- The [Borrowser profile](profiles/borrowser.toml) records the source repository,
  branch conventions, selected skills, role and model preferences, edit scope,
  correction limits and examples of Borrowser checks.

Run `make check` locally to check Git hygiene and TOML syntax. The workflow
name and model settings are reference values. Holy does not yet install these
assets, configure providers or run issues autonomously. Execution, conversation
management, checkpoints, concurrency and recovery belong in native T3 Code.

See [Contributing](CONTRIBUTING.md) for prerequisites and validation,
[Security](SECURITY.md) for private data and access rules, and the
[MIT License](LICENSE) for reuse.

## Recover the previous source

The archival tag `archive/holy-server-v1` identifies the last server version.
The commit below also works in a full checkout without the tag. These commands
show its README and export the source without switching branches. Choose an
unused output filename outside the checkout.

```sh
base=1ac95b6125c38d91302caa48298dcde0c3b4999a
git show "${base}:README.md"
git archive --format=tar --output=../holy-server-v1.tar "$base"
```

This recovers version-controlled files only. Private settings and runtime
data are outside Git.
