# Contributing to Holy

Read [AGENTS.md](AGENTS.md) and the affected engineering assets. Describe the
problem, intended behavior and scope. Keep project-specific requirements in
the project rules, profile and skills. Check that shared instructions still
work for both roles.

## Local checks

From the repository root, use Git, Make and Python 3.11 or newer. No Python
packages or provider access are needed.

```sh
make check
git status --short --untracked-files=all
git diff --check HEAD
git diff HEAD
```

CI and the optional pre-commit hook run `make check`. It checks tracked content
for whitespace errors and conflict markers, rejects tracked paths matching
repository ignore rules and runs the offline profile and installation tests
in [test_install.py](test_install.py). The tests use temporary homes and
stand-in executables. Run `pre-commit run --all-files` to exercise the
hook if pre-commit is available.

Review new files separately because Git diff omits untracked files. On macOS
`make cuc-diff` copies unstaged and untracked changes to the clipboard. Follow
changed links, match skill names to their folders and check that project rules,
role instructions and model settings agree. Provide actual validation results
and remaining limitations. See [Security](SECURITY.md) before sharing changes.

## Licensing

Contribute only material you can license under the [MIT License](LICENSE).
Identify third-party sources and licenses and preserve required notices.
