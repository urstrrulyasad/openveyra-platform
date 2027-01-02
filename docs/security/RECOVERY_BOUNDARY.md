# Recovery and backup safety boundary

Snapshot and restore are now **create-only** directory operations. Select a new destination directory. Existing data is never replaced by these commands, even if the target is empty. Restore must publish outside its source snapshot: even a missing nested parent is refused before directory creation, preserving the snapshot and its integrity verification across interruptions.

```sh
openveyra manage recovery snapshot --dir recovery/policy-20261231 --files policy.conf
openveyra manage recovery verify --dir recovery/policy-20261231
openveyra manage recovery restore --dir recovery/policy-20261231 --target recovery/restored-policy
```

The three generic commands above remain **integrity-only**. Use the separate authenticated commands below when authenticity matters. The generic commands refuse snapshots with an authentication tag. SHA-256 alone is not proof of authenticity. Select a trusted local parent directory; symbolic-link path components, unsafe/duplicate names, manifest collisions and unexpected payloads are rejected. A private random sibling workspace is created before writing content. Restore uses the exact manifest read and authenticated once, verifies the staged bytes, and publishes a complete new directory using an atomic same-volume move. There is no non-atomic or overwrite fallback.

An exclusive publish marker prevents concurrent cooperating OpenVeyra publishers from replacing one another. A crash may leave a marker or private staging directory. An administrator must investigate and manually remove an abandoned marker/workspace only after confirming no process is active. Power-loss durability, hostile same-user or OS administrator behavior, shared network filesystems and rollback of live services are outside this boundary.

## Authenticated configuration recovery

Use a trusted, stopped source and private, existing local parent directories.
The installed CLI prompts for the passphrase in a local terminal without echo.
It accepts explicit file paths, not directories, archive paths, or HTTP input.

    openveyra manage recovery config-backup backups/before policy.conf app.properties .openveyra-java-version
    openveyra manage recovery config-verify backups/before SAVED_ID
    openveyra manage recovery config-restore backups/before SAVED_ID review/previous
    openveyra manage recovery config-change-passphrase

For `config-backup`, `config-verify` and `config-restore`, optionally append
`--json` after all other options. Keep stdin and stdout attached to a private
interactive terminal for hidden prompts; shell redirection and pipelines are
not supported. After success, retain only the single JSON receipt line in a
trusted private record, not the terminal transcript. Paste that line (without
a line break) into the corresponding one-shot protected Studio input for
immediate review, or import a private JSON file. Only successful local
operations print a bounded receipt containing the action, selection and exact snapshot ID
plus fixed format/version fields. Configuration verification and restoration
always require the independently recorded ID and therefore report `PINNED`.
The Studio **Backup recovery** tab can prepare inert local command templates
and compare a separately retained backup receipt with a later result. It never
opens a snapshot, persists or displays the identifier, runs maintenance or
applies a policy. The masked paste fields clear immediately, and no clipboard
API or receipt upload is used. Invalid replacement clears that slot; clear,
tab exit and disconnect discard both in-memory receipts. Matching reported IDs are not authentication or permission;
retain trusted evidence separately and independently verify the intended
configuration before any live use. No receipt on refusal; an output failure
after an operation does not establish that no files were created.

The first command creates a new snapshot and prints a 64-character snapshot
ID. Save it separately in a trusted change record. Substitute that saved ID
for SAVED_ID above; do not read it from the backup you are trying to check.
It is the authentication tag of the ordered manifest. Identical contents,
filenames and order under the same key share an ID. It is not a secret key or
proof of freshness. A different valid snapshot is rejected when its ID differs.

The configuration key is independent of H2 recovery. At first backup confirm
a new passphrase of 12 or more characters and independently back up the
protected file under ~/.openveyra/recovery/config.key. Verification and restore
never create missing keys. The optional passphrase change rewraps the same key.
Keep the new key file backed up and protect any old copies as well.

Select 1–128 small files with distinct portable basenames (case-insensitive)
and up to 64 MiB total before copying: .conf, .properties, .policy, .json,
.ini, .yaml, .yml, .toml, .xml, or the project .openveyra-java-version file.
Quiesce writers first. Files are stored flat under their basenames. Do not
include secrets, key material, protected update state or live databases.
**Contents are authenticated, not encrypted.** Use private encrypted storage.

Restore publishes only a new review directory outside the snapshot. It
never applies settings, resets an anti-rollback counter or starts services.
Before cutover, independently verify that the policy version is permitted
and security controls remain enabled. A saved ID cannot decide which
policy version is authorized. Do not deploy older policy simply because
its content passed authentication.

## Embedded H2

The internal H2 service uses native `BACKUP TO` on the local file-based OpenVeyra database and requires a MAC key. Each invocation creates a private random backup workspace. The resulting single-database ZIP is placed in an authenticated snapshot. Restore refuses existing target directories, invalid database names, unsigned/wrong-key snapshots and non-MVStore archive shapes; only one bounded MVStore entry is extracted to a fixed filename. The staged database must open with `IFEXISTS=TRUE` and satisfy the telemetry and audit schema health queries before it is published. The source database is never overwritten. The local stopped-H2 CLI supports a custom database username and password via hidden prompts. Encrypted H2 databases, PostgreSQL HA and broader recovery scenarios remain outside this service's scope. See [local authenticated recovery](../COMMUNITY_H2_RECOVERY.md).

**Confidentiality:** owner-only filesystem permissions protect local backup data, but HMAC is not encryption. Use a secure volume, access-controlled storage, and an independent protected authentication key. Do not upload sensitive banking backups to public services. Secure admin provisioning, authenticated online management endpoints for H2, crash qualification, backup-at-rest encryption policy and cutover to restored data remain separate tasks. No remote restore action is exposed to read/ingest users.

### Linux accounts without a writable home

Append **--key-dir /absolute/private/path** as the final two arguments on
each of the four config commands above. This selects a dedicated
`openveyra-config.key` instead of the home-directory key. It does **not**
move existing keys, reuse the H2 key, or fall back to another location.

    openveyra manage recovery config-backup backups/before site.ini --key-dir /srv/service/keys
    openveyra manage recovery config-verify backups/before SAVED_ID --key-dir /srv/service/keys
    openveyra manage recovery config-restore backups/before SAVED_ID review/previous --key-dir /srv/service/keys
    openveyra manage recovery config-change-passphrase --key-dir /srv/service/keys

Use the same non-root service account and a pre-created, locally owned
0700 directory under trusted parents, with no symlinks. Keep configuration
inputs, snapshots and restore destinations outside it. Existing keys must
be singly linked, account-owned regular files with mode 0600. Only backup
can initialize the key. Keep a separate protected copy of the key and keep
the passphrase out of scripts, command arguments and snapshot contents.
