# Security

## Report privately

Use GitHub's private vulnerability reporting option when enabled. Otherwise ask the maintainer for a private channel without disclosing details. Provide the affected version, impact and a minimal redacted reproduction. Never post tokens, private keys, inventory, evidence, session IDs, server logs, screenshots of approvals or a real candidate patch.

## Trust boundaries

- Treat administrator SSH and controller configuration as privileged. Verify host keys independently. Use distinct administrator and engineering identities. The engineering account must have no sudo grant.
- Keep inventories, target settings, Vault data, recovery archives, host trust, account state and private operator records outside Git. Ignore rules and hooks cannot protect material already in history. Scan both the proposed tree and all refs before publishing.
- Restrict publication access to one repository. Keep branch rules active and auto-merge disabled. Only the repository owner authorizes a merge. A stolen write-capable credential can bypass workflow restrictions.
- Keep credentials out of issue text, source, prompts, process arguments, service logs and agent-accessible directories. Review third-party actions and dependency changes. Use offline qualification under managed permissions and review what the tests actually cover.
- Use only included subscription allowance with zero spendable credits. The owner must verify automatic reload is disabled. Never reinterpret an explicit denial as a transient outage.

## Suspected exposure

Restrict access and revoke exposed credentials at their issuer. Rotate affected credentials and audit provider activity. Preserve incident evidence privately. Removing a file in a later commit does not erase it from prior commits, forks or caches. Follow [GitHub's removal guidance](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository) under separate authorization. Verify backup integrity before recovery.

## Legacy deployments

Use the [pinned recovery procedure](docs/legacy-recovery.md) to review dispatcher-specific credential storage, publication permissions and retention practices. Keep legacy approvals, evidence and account data private during inspection and recovery.
