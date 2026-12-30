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
with `PROJECT=borrowser` or `PROJECT=wilson`.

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

## Start a Wilson issue

Install and check Wilson from the Holy checkout.

```sh
make install PROJECT=wilson
make check PROJECT=wilson
```

Open a new T3 Code conversation in the `functional-services` checkout. Use a
work-approved AI provider with native subagents and permissions to run commands,
edit the issue worktree and publish an MR. Have the existing `jira-onprem` MCP
connection and Git hosting authentication available in that session. For GitLab,
use authenticated `glab` or an existing approved integration that can create MRs
and inspect pipelines.

```text
$wilson-implement-issue <JIRA-KEY>
```

For Claude Code, install the same skills into the Claude provider's skills
folder. Use its configured folder if it differs from `~/.claude`.

```sh
make install PROJECT=wilson SKILL_DIR="$HOME/.claude/skills"
make check PROJECT=wilson SKILL_DIR="$HOME/.claude/skills"
```

In T3 Code, run **Restart agent session** from the command palette. Select the
skill from the `$` menu, or invoke it at the start of the message with
`/wilson-implement-issue <JIRA-KEY>`.

A Jira issue URL also works. Supply an explicit epic key or URL when needed, or
paste the issue and relevant epic context during a Jira outage. Include the issue
key for the MR reference.

The agent works in an isolated Git worktree, tests the change, and obtains
approval from a [separate reviewer](projects/wilson/agents/reviewer.md). It then
opens a non-draft MR, follows CI, and fixes and resubmits changes for review as
needed. The agent reports merge readiness and any outstanding required human
reviews. You merge manually.

## Add a project

Create its skill directories under `projects/<project>/skills/`. Use unique
lowercase, hyphenated names prefixed with `<project>-`. Match each directory
name in the `name` field of its skill's YAML frontmatter and include a
`description`. Add agent instructions under `agents/` as needed. Run
`make install` and `make check`.
