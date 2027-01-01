# Recovery and backup safety boundary

Snapshot and restore are now **create-only** directory operations. Select a new destination directory. Existing data is never replaced by these commands, even if the target is empty.

```sh
openveyra manage recovery snapshot --dir recovery/policy-20261231 --files policy.conf
openveyra manage recovery verify --dir recovery/policy-20261231
openveyra manage recovery restore --dir recovery/policy-20261231 --target recovery/restored-policy
```

The generic CLI remains an **integrity-only** local snapshot/restore tool. HMAC-authenticated snapshots require the matching key through the internal service; the CLI cannot verify or restore them as if they were ordinary snapshots. SHA-256 alone is not proof of authenticity. Select a trusted local parent directory; symbolic-link path components, unsafe/duplicate names, manifest collisions and unexpected payloads are rejected. A private random sibling workspace is created before writing content. Restore uses the exact manifest read and authenticated once, verifies the staged bytes, and publishes a complete new directory using an atomic same-volume move. There is no non-atomic or overwrite fallback.

An exclusive publish marker prevents concurrent cooperating OpenVeyra publishers from replacing one another. A crash may leave a marker or private staging directory. An administrator must investigate and manually remove an abandoned marker/workspace only after confirming no process is active. Power-loss durability, hostile same-user or OS administrator behavior, shared network filesystems and rollback of live services are outside this boundary.

## Embedded H2

The internal H2 service uses native `BACKUP TO` on the local file-based OpenVeyra database and requires a MAC key. Each invocation creates a private random backup workspace. The resulting single-database ZIP is placed in an authenticated snapshot. Restore refuses existing target directories, invalid database names, unsigned/wrong-key snapshots and non-MVStore archive shapes; only one bounded MVStore entry is extracted to a fixed filename. The staged database must open with `IFEXISTS=TRUE` and satisfy the telemetry and audit schema health queries before it is published. The source database is never overwritten. The local stopped-H2 CLI supports a custom database username and password via hidden prompts. Encrypted H2 databases, PostgreSQL HA and broader recovery scenarios remain outside this service's scope. See [local authenticated recovery](../COMMUNITY_H2_RECOVERY.md).

**Confidentiality:** owner-only filesystem permissions protect local backup data, but HMAC is not encryption. Use a secure volume, access-controlled storage, and an independent protected authentication key. Do not upload sensitive banking backups to public services. Secure admin provisioning, authenticated online management endpoints for H2, crash qualification, backup-at-rest encryption policy and cutover to restored data remain separate tasks. No remote restore action is exposed to read/ingest users.
