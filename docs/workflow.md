# Engineering package

[Engineering stages and review rules](../workflow/ENGINEERING.md) define
the methodology. [Role prompts](../workflow/config.toml),
[Borrowser project rules](../workflow/BORROWSER.md) and
[skills](../workflow/skills/) are maintained in Git. The
[project profile](../profiles/borrowser.toml) selects the repository, branch
namespace, project rules, skills, local validation commands and correction
limits. It configures provider, model, reasoning effort and service tier per
role. Codex with GPT-6.2 Sol is the reference for both roles, with High for
engineering and Extra High for review, both on Standard (`default`).

Generate the package on standard output with the local configuration dependencies
installed. It contains the selected project settings, role instructions and
asset text. It reads no deployment files and writes no profile or runtime state.

```sh
python -B scripts/holy-package.py --project profiles/borrowser.toml
```

The future T3 workflow needs a separate, read-only reviewer conversation,
engineer edits within independently approved implementation scope, protection
of existing work, credential isolation and owner-controlled publication.
Instructions alone cannot enforce those boundaries. If native controls cannot
enforce a required boundary, identify the specific gap and obtain an owner
decision before enabling the affected operation. T3 installation and workflow
execution are covered by the [Holy v1 milestone](https://github.com/joris97jansen/holy-project/milestone/2).

Earlier standalone macOS checks with Codex 0.175.0 allowed a filesystem read
outside the intended scope under both the named and legacy read-only policies.
An explicit deny still blocked access to a synthetic authentication file.
End-to-end credential isolation through T3 Code, including its GitHub tool
routes, remained unverified.
The T3 service installation in #54 can proceed independently.
