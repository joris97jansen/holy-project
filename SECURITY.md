# Security

## Report privately

Use GitHub's private vulnerability reporting option when enabled. Otherwise ask the maintainer for a private channel without disclosing details. Provide the affected version, impact and a minimal redacted reproduction. Never post tokens, private keys, inventory, evidence, session IDs, server logs, screenshots of approvals or a real candidate patch.

## Trust boundaries

- Treat administrator SSH and controller configuration as privileged. Verify host keys independently. Use distinct administrator and engineering identities. The engineering account must have no sudo grant.
- Keep inventories, target settings, Vault data, recovery archives, host trust, account state and private operator records outside Git. Ignore rules and hooks cannot protect material already in history. Scan both the proposed tree and all refs before publishing.
- Restrict publication access to one repository. Keep branch rules active and auto-merge disabled. The dispatcher has no merge action. A stolen write-capable credential can have greater power than the operations Holy implements.
- Keep credentials out of issue text, source, prompts, process arguments, service logs and agent-accessible directories. Review third-party actions and dependency changes. Qualification executes project code offline under managed permissions. Isolation does not establish that the tests are adequate.
- Use only included subscription allowance with zero spendable credits. The owner must verify automatic reload is disabled. Never reinterpret an explicit denial as a transient outage.

## Install the publication credential

Use a dedicated [fine-grained token](https://docs.github.com/en/rest/authentication/permissions-required-for-fine-grained-personal-access-tokens) restricted to the configured repository. Select Contents and Pull requests read/write, Actions read and the included Metadata read. Keep administration, ruleset bypass, workflow modification and account permissions off. Verify the base branch requires the configured check. The engineering login needs no copy of this token.

On the verified encrypted volume, as root in an unrecorded Bash session, install a fresh credential once. The existing path must be absent. Use the same path and permissions for any separately approved rotation.

```bash
(
  set -e
  umask 077
  /usr/local/bin/holy-engineering-shell --check
  file=/srv/engineering/.holy-hs5-github
  test ! -e "$file" && test ! -L "$file" || exit 1
  IFS= read -rs -p 'Repository token: ' value
  printf '\n'
  test -n "$value"
  set -C
  printf '%s\n' "$value" > "$file"
  unset value
)
```

Verify root ownership and mode 0600. The credential sits outside the engineering home and backup capture. `./holy health` checks repository access when the server is ready. A successful read alone does not establish write permissions.

## Suspected exposure

Restrict access and revoke exposed credentials at their issuer. Rotate affected credentials and audit provider activity. Preserve incident evidence privately. Removing a file in a later commit does not erase it from prior commits, forks or caches. Follow [GitHub's removal guidance](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository) under separate authorization. Verify backup integrity before recovery.
