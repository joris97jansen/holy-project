# Holy

Holy keeps the engineering instructions and project settings for local
development with T3 Code in Git. The first target is macOS on Apple Silicon.
Borrowser, a Rust browser engine, is the reference project.

## What is here

The [engineer](workflow/skills/holy-engineer/SKILL.md) and
[independent reviewer](workflow/skills/holy-reviewer/SKILL.md) follow the
[shared methodology](workflow/ENGINEERING.md) in two persistent conversations
per issue. The [Borrowser rules](workflow/BORROWSER.md) and four project
[skills](workflow/skills/) cover browser standards, intake and planning,
test selection, architecture and review.

Holy installs instructions. T3 Code owns execution, conversations, checkpoints,
concurrency and recovery. **HL2 does not run issues.** It leaves the local
`borrowser-auto` prototype alone. Do not start it to test installation.
It grants full access to both threads and can publish changes.

## Install, update and remove

Tested on macOS Apple Silicon with T3 Code Desktop and CLI 0.1.18, Codex CLI
0.180.0 and Copilot CLI 1.0.129. Install Git, GitHub CLI (`gh`), Make,
Python 3.11+ and [T3 Code](https://t3.codes/docs/install) including its
`t3` command. Put at least one provider CLI on PATH. On a fresh machine
use `npm install -g @openai/codex` or `npm install -g @github/copilot`
with a supported Node installation, or use T3's provider setup.

```sh
git clone https://github.com/joris97jansen/holy-project.git
cd holy-project
make install
```

Sign in once as described below, then open T3 Code and check **Settings →
Providers** on the environment running the CLI. Check the skill picker in a
new draft for `holy-engineer`, `holy-reviewer` and the four names in the
[profile](profiles/borrowser.toml). Select only the assigned role and specify
the project ID. No prompt needs to be sent to check availability.

`make install` reads the profile's roles and skill list and links their
directories under `~/.agents/skills/`. Both [Codex](https://developers.openai.com/codex/skills/)
and Copilot discovered all six links locally. Outside a Git repository under
the home directory, Copilot's SDK can list the same path as both personal
and inherited. These links are user-wide. Use a trusted checkout and a
separate OS account or machine for professional work.
With a separate `COPILOT_HOME`, set `COPILOT_SKILLS_DIRS` to the approved
skills directory in that instance if needed. Check for disabled skills under
[Tools](https://t3.codes/docs/tools) and provider settings.

- Update a clean checkout with `git pull --ff-only` and `make install`.
  Edits are visible through the links immediately. Refresh the provider or
  reopen T3 Code if the list is cached.
- Conflicting files, directories, foreign or broken links and linked parent
  directories stop installation. Inspect the reported path before retrying.
- Run `make uninstall` before moving the checkout or dropping skill names.
  It removes only the listed links targeting this checkout by absolute path,
  including matching links already present. Other links and parent directories
  stay in place. No provider, workflow or project registration is changed.

## Choose a project and role

Edit [profiles/borrowser.toml](profiles/borrowser.toml) and run `make check`.
Each role has its own T3 `model` table. Set `instanceId` to the approved
provider instance, `model` to a listed ID, and `options` to that model's
supported ID/value pairs. Remove unsupported options when switching. Verify
the selection in the T3 picker. Stop if unavailable. Never substitute another
provider, model, effort or speed automatically.

Today, apply the profile manually in each draft. The
[T3 CLI](https://t3.codes/docs/cli) also accepts `--provider`, `--model` and
repeated `--option id=value` on `thread configure`. T3's [project file](https://t3.codes/docs/t3-json)
supports actions and worktree settings. It does not import Holy TOML.
The role settings, repository and branch, rules, validation examples and
correction limits are inputs for HL3. T3 discovers [workflows](https://t3.codes/docs/workflows)
in `~/.t3/workflows` or `T3CODE_WORKFLOWS` when enabled. Installation
leaves this directory and the Labs switch alone.
The two-issue concurrency setting awaits HL4 qualification.

Choose **Supervised** (`approval-required`) for both roles. T3 maps that to
Codex read-only sandboxing with approvals or Copilot manual approvals.
Approvals, tools and configuration can still permit writes. Deny reviewer
edits. Before any execution, verify read-only review across all tools,
credential isolation, included allowance, zero credits and disabled automatic
reload per [Security](SECURITY.md). A role prompt cannot enforce these.

## Providers

**[Codex through ChatGPT](https://t3.codes/docs/providers-codex).** Run
`codex login` and choose ChatGPT if needed. Check `codex login status` and
confirm the same account and config folder in T3. The local Codex
[app server](https://developers.openai.com/codex/app-server/) listed
`gpt-6.2-sol` with High reasoning. T3 mapped both roles to
`reasoningEffort=high` and `serviceTier=default` (Standard). Recheck with
`codex debug models` and the picker. Use Codex `/status`, T3 Usage or
`t3 usage limits` for allowance windows. Cached limits and cost estimates
cannot confirm automatic reload. No model turn was run.

**[GitHub Copilot](https://t3.codes/docs/providers-copilot).** Enable the
dedicated provider in T3 and check its Command. Use `copilot login` (browser
or `--device-code`) and `/user` to verify the intended identity. Use the OS
keychain. A VS Code session is separate. CLI token environment variables can
override stored accounts and `gh` can supply a fallback login. Do not extract
tokens or switch the personal `gh` account. Check the effective T3 identity.

For Enterprise Managed Users, use the approved identity and SSO, authorize
the organization if required and use `--host https://example.ghe.com` only
for a dedicated host. Check [authentication options](https://docs.github.com/en/copilot/how-tos/copilot-cli/set-up-copilot-cli/authenticate-copilot-cli),
entitlement and CLI policy. Use `/model` and T3's refreshed list for explicit
models and supported reasoning levels (`--model`, `--reasoning-effort` in
the CLI). Check `/usage` and T3 Limits. Account models, permissions and
allowances still need an authorized live check.

### Compatible gateways

Add a separate instance under Providers. Keep private settings outside Git
in the approved environment. T3's `T3CODE_HOME` or `--base-dir` separates
server state. Provider homes, OS credentials and global skills have their own
scope. Use sensitive instance variables for secrets and keep them out of tools.

- For [Copilot BYOK](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/use-byok-models),
  configure `~/.copilot/providers.json` or `COPILOT_PROVIDERS_CONFIG` and
  refresh T3 for `provider/model`. For a single endpoint, the CLI also
  supports these instance variables, exposed as `custom/example-model`.
  Supply `COPILOT_PROVIDER_API_KEY` or `COPILOT_PROVIDER_BEARER_TOKEN`
  privately when required. An explicit providers file takes precedence.

  ```text
  COPILOT_PROVIDER_TYPE=openai
  COPILOT_PROVIDER_BASE_URL=https://gateway.example.invalid/v1
  COPILOT_PROVIDER_WIRE_API=responses
  COPILOT_MODEL=example-model
  ```

  OpenAI-compatible endpoints can also use `completions`. Azure and Anthropic
  have separate types. Check quota with the gateway operator.
- For [Codex](https://developers.openai.com/codex/config-advanced/), select a
  separate Config folder (`CODEX_HOME`). Its private `config.toml` can name a
  Responses API provider and reference an environment variable by name.

  ```toml
  model_provider = "example"
  model = "example-model"
  [model_providers.example]
  name = "Example"
  base_url = "https://gateway.example.invalid/v1"
  wire_api = "responses"
  env_key = "EXAMPLE_GATEWAY_KEY"
  ```

The Codex example passed local startup configuration validation. T3's Copilot
SDK read a synthetic model from `providers.json` offline. Neither path has
been tested against a gateway. Verify the exact model ID in
T3, authentication, streaming, tool calls and permissions, structured results,
reasoning options and thread continuation before use. A reachable URL alone
is insufficient. Never route a personal subscription to a private gateway.

See [Contributing](CONTRIBUTING.md) for offline checks and the [MIT License](LICENSE)
for reuse.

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
