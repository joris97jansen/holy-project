# Holy

Holy keeps reusable engineering skills and agent instructions in one checkout.
Each project owns its `projects/<project>/skills/<project>-<skill>/SKILL.md`
files and any `projects/<project>/agents/*.md` instructions.

## Install on macOS

Use Git, Make and the system zsh. For Borrowser, have Codex, authenticated
GitHub CLI (`gh`) and the Borrowser toolchain available in T3 Code.

```sh
git clone https://github.com/joris97jansen/holy-project.git
cd holy-project
make install
make check
```

Keep the checkout in place. Holy links skill directories into
`~/.agents/skills/`. Agent instructions stay in Holy. `make check` verifies
local files, skill names and links. To update, run `git pull --ff-only`,
`make install` and `make check` from Holy. Run `make uninstall` to remove
this checkout's links. Limit any of these Make commands to one project
with `PROJECT=borrowser`.

## Start a Borrowser issue

Open a new conversation in the Borrowser checkout in T3 Code. Choose
**Codex** and **Full Access**. Send an issue number or GitHub issue URL.
The agent reads the issue's milestone when available.

```text
$borrowser-implement-issue 1155
```

You can also supply the milestone explicitly.

```text
$borrowser-implement-issue

Milestone: https://github.com/joris97jansen/borrowser/milestone/98
Issue: https://github.com/joris97jansen/borrowser/issues/1155
```

The agent works in a new Git worktree from `origin/master`, tests the change
and delegates independent review to a separate native agent. The reviewer
inspects the actual worktree using [reviewer.md](projects/borrowser/agents/reviewer.md).
Publication requires independent approval. The main agent then commits,
pushes, opens a non-draft PR against `master` and monitors CI. It fixes and
resubmits changes for review as needed and reports the PR's readiness or
any blocker. You merge manually.

## Add a project

Create its skill directories under `projects/<project>/skills/`. Use unique
lowercase, hyphenated names prefixed with `<project>-`. Match each directory
name in the `name` field of its skill's YAML frontmatter and include a
`description`. Add agent instructions under `agents/` as needed. Run
`make install` and `make check`.
