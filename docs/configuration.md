# Host configuration

The [public inventory](../inventory/example.yml) gives the supported Ansible variables. Keep your completed copy outside Git. The reference playbooks address one `holy-server` in the `holy_server` group through the `holy-admin` SSH alias.

| Setting | Operator input |
| --- | --- |
| `holy_server_type`, `holy_location`, `holy_volume_gb` | Review instance type, location and volume size for the intended host. |
| `holy_server_id`, `holy_firewall_id`, `holy_volume_id`, `holy_hetzner_ssh_key_id` | Record the numeric identities in the dedicated Hetzner project. Provisioning checks resource identity and drift. |
| `holy_luks_uuid`, `holy_filesystem_uuid` | Record the verified encrypted device and filesystem identities before applying storage or installing tooling. |
| `holy_admin_key`, `holy_engineer_key`, `holy_ssh_kex` | Use distinct Ed25519 public keys and an approved hybrid key exchange supported on both ends. |
| `ansible_ssh_common_args` | Specify the absolute path to the private SSH configuration using `-F`. Verify and pin the server host key independently. |
| `holy_backup_repository`, `holy_backup_schedule` | Use an approved S3 destination. Enable the timer only after verifying a successful capture and the routine credentials. |

Keep the inventory, SSH configuration, known hosts and private keys outside the checkout. Use mode 0700 for the configuration directory and mode 0600 for private files. Supply `INVENTORY` explicitly when running a host playbook through Make. For an offline parse of the public example, run `ansible-inventory -i inventory/example.yml --graph` or `make check`.

The existing Borrowser role and model settings are preserved under [workflow](workflow.md). For the legacy target JSON and dispatcher settings, use the [pinned recovery guide](legacy-recovery.md#retrieve-and-check-the-release).
