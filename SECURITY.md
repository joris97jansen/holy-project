# Security

## Report privately

Use GitHub private vulnerability reporting when available. Otherwise request
a private channel from the maintainer without disclosing details. Provide the
affected revision, impact and a minimal redacted reproduction.

## Protect local work

- Keep credentials, private endpoints, personal paths, proprietary instructions,
  runtime state and conversation history outside Git. Keep secrets out of
  prompts, logs, command arguments, screenshots and review material. Use
  synthetic examples. Keep personal and professional data separate.
- Limit access to the approved project and issue. Keep credentials and
  publication rights outside agent access. Verify effective read-only review
  and credential isolation across files and tools before enabling execution.
  Instructions alone cannot enforce permissions. Stop the affected operation
  if those boundaries cannot be verified.
- Respect explicit denials and usage limits. Use only approved providers and
  included allowance. Verify zero spendable credits and disabled automatic
  reload. Never switch providers or incur charges automatically.
- Review changes to permissions, dependencies and CI actions. Keep branch
  protections active. The owner controls publication and merging.

## Before publishing

Review the complete proposed tree, including new files. Ignore rules and hooks
cannot detect secrets in ordinary source files. Use Gitleaks v8 on a clean
publication tree and all local refs. Investigate any findings privately.

```sh
gitleaks dir --redact=100 .
gitleaks git --redact=100 --log-opts="--all --full-history" .
```

If exposure is suspected, restrict access, revoke and rotate affected
credentials at the issuer and audit activity. Preserve evidence privately.
Deleting a file leaves earlier copies in history, forks and caches. Coordinate
any history changes with the owner.
