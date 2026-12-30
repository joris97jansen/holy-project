# Holy

Holy keeps native T3 Code workflows, agent instructions and engineering skills
in Git. Each project lives in `projects/<project>/`. Its `workflows/*.ts` files
select models and load `agents/*.md` directly. Each skill lives in
`skills/<project>-<skill>/SKILL.md`.

## Install on macOS

Use Git, Make, the system zsh and T3 Code with **Settings → Labs → Workflows**
enabled. For Borrowser, register its checkout as a local T3 project and have
`t3`, authenticated GitHub CLI (`gh`), Codex and the Borrowser toolchain on PATH.

```sh
git clone https://github.com/joris97jansen/holy-project.git
cd holy-project
make install
make check
```

Keep the checkout in place. Holy links each workflow into `~/.t3/workflows/`
and each skill into `~/.agents/skills/`. Move conflicting files or foreign links
aside yourself. `make check` verifies files, names and links locally. It does
not start T3 or a provider.

Update from the Holy checkout with

```sh
git pull --ff-only
make install
make check
```

Installation refreshes newer workflows with `touch -h`. After moving a
workflow to a new path, fully quit and reopen T3 Code once. Version 0.1.18
can cache the old path even when the link is correct.

Omit `PROJECT` for all projects, or select one as needed.

```sh
make install PROJECT=borrowser
make check PROJECT=borrowser
make uninstall PROJECT=borrowser
```

Uninstall removes only this checkout's links. To add a project, create its
directory with just the resources it needs. Prefix workflow filenames and
skill names with `<project>-`. Match each skill's `name:` in the Markdown
frontmatter to its directory. Run install and check again.

Use `make cuc-diff` to copy unstaged changes and untracked files to the
macOS clipboard as a zero-context diff.

## Skill visibility

Providers can discover globally linked skills across projects. In T3's
[per-project settings](https://t3.codes/docs/tools#per-project), set
`projectSettingsOverrides.<project-id>.disabledSkills` in
`~/.t3/userdata/settings.json` by exact skill name. For example,
`"borrowser-issue-intake-v2": true` hides that skill in the selected project.
`false` restores a skill hidden at environment level. Codex supports this
T3 setting. Other clients can still discover the links.

## Start Borrowser Issue

[borrowser-auto](projects/borrowser/workflows/borrowser-auto.ts) gives the
engineer a fresh Git worktree from `origin/master`. An independent reviewer
inspects the tested implementation. T3 reuses both threads for up to three
corrections. Changes stay local and uncommitted. Use
`$borrowser-milestone-planner-v2` separately for milestone proposals.

Both roles use `gpt-6.2-sol` with High reasoning. T3 runs the engineer in Auto
and the reviewer in Supervised. Verify tool permissions, read-only review,
credential isolation and included usage before live work. Keep spendable
credits at zero and automatic reload off.

In **Settings → Projects → Borrowser → Actions → Add**, name the local
action **Start Borrowser Issue**. Leave automatic triggers off. Set the command to

```sh
bash -c 'read -rp "Issue number? " n && [[ $n =~ ^[1-9][0-9]*$ ]] && t3 workflow start borrowser-auto --key "borrowser-$n" --input "{\"project\":\"$T3CODE_PROJECT_ROOT\",\"issue\":$n}"'
```

Open Borrowser, select **Start Borrowser Issue** from the command palette
and enter the issue number in the terminal. Or run from the registered
Borrowser root with the desired number.

```sh
n=123
t3 workflow start borrowser-auto --key "borrowser-$n" --input "{\"project\":\"$PWD\",\"issue\":$n}"
```

Follow progress and inspect the result in **Workflows**. Reusing the key
returns the existing run. To start fresh after a stopped run, use a new key
each time. The new branch and worktree include a short T3 run ID, leaving
the previous work intact.

```sh
n=123
t3 workflow start borrowser-auto --key "borrowser-$n-fresh-1" --input "{\"project\":\"$PWD\",\"issue\":$n}"
```
