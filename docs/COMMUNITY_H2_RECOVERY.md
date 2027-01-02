# Local embedded H2 backup and recovery

Regular JVM execution does not depend on the OpenVeyra collector database. For
standalone Community installations, a local operator can back up or restore the
embedded H2 database using the installed private management JVM. PostgreSQL
fleet backup is outside this command's scope.

**Stop Studio/its collector service before using the direct maintenance
command**. Use the configured H2 database base path (without the `.mv.db`
extension). Do not copy the open database file or use these commands on an
untrusted database. H2's exclusive lock refuses a competing offline connection;
the command does not stop or restart a service, change a live data directory,
or open a network maintenance endpoint.

```text
openveyra manage recovery h2-backup <database-base> <new-snapshot-dir>
openveyra manage recovery h2-verify <snapshot-dir>
openveyra manage recovery h2-check <snapshot-dir> <existing-private-work-dir>
openveyra manage recovery h2-restore <snapshot-dir> <new-db-dir> openveyra
openveyra manage recovery h2-upgrade-copy <snapshot-dir> <new-db-dir> openveyra
```

On Linux use the version-specific command (for example `openveyra-21`).
A non-default H2 database user can be selected with `--db-user <user>` in
the backup, check, restore and upgrade-copy commands. The database password and recovery passphrase
are entered at hidden terminal prompts, not in environment variables, command
arguments or Studio. Blank database passwords are only appropriate where the
local installation specifically uses them. No command accepts arbitrary JDBC
URLs, connection options, or server paths over HTTP.

The initial backup generates an independent random key stored encrypted
under the user's `.openveyra/recovery/master.key` with a confirmed 12+ character
passphrase. Back up the encrypted key file separately; the same key and
passphrase are required to verify or restore after moving to another system.
No passphrase recovery or central credential escrow exists. A missing master
key is never created by verify/restore. Preserve old key files for old backups.

The H2 `BACKUP TO` operation produces a transaction-consistent ZIP. OpenVeyra
authenticates the snapshot manifest and verifies the archive before restore,
extracts exactly one MVStore file, validates its schema with the supplied
database credentials, and publishes into a new private directory atomically.
An existing destination, invalid key, corrupted snapshot or unsafe archive is
refused. The restored database must be independently inspected and an operator
must perform any service cutover.

**H2 snapshot contents are not encrypted** by this feature. They may contain
private telemetry and audit data: store them in an encrypted volume with
appropriate access controls. Authentication detects tampering, not disclosure.
The online backup primitive is covered by live H2 integration tests; this CLI
uses a stopped database, not a remote online backup administration service.
No crash/power-loss or production disaster-recovery certification is claimed.

## Linux service accounts without a home

The Debian service account does not need a home directory. For a stopped
collector, an administrator can provision a dedicated local key directory
outside the database, snapshots, scratch and restore locations. It must
already exist, be owned by the account running recovery and have mode 0700.
Use a physical absolute path without symbolic links. Keep the directory on
trusted storage, protected from other writers, and available only during
maintenance where possible.

For example, with the JDK 21 service **already stopped**, the default H2
database location and pre-provisioned directories, run these in a private
terminal as the non-root openveyra-21 account. Replace SNAPSHOT_ID with
the value independently recorded from backup output.

    openveyra-21 manage recovery h2-backup /var/lib/openveyra/jdk-21/data/openveyra /srv/ov-backups/first --key-dir /srv/ov-keys/jdk-21
    openveyra-21 manage recovery h2-verify /srv/ov-backups/first --key-dir /srv/ov-keys/jdk-21 --snapshot-id SNAPSHOT_ID
    openveyra-21 manage recovery h2-check /srv/ov-backups/first /srv/ov-scratch/check --snapshot-id SNAPSHOT_ID --key-dir /srv/ov-keys/jdk-21

Only h2-backup can initialize the encrypted **openveyra-h2.key** in that
directory, after confirmation. Retain a separate protected copy. Supply the
same --key-dir for h2-restore, h2-upgrade-copy or change-passphrase. It
does not select configuration backups, move existing keys or fall back to
the home key. Missing or insecure keys are refused. Omitting the option
retains the original per-user behavior. Do not run the service as root,
share the key directory across services or make the database world-readable.
A trusted local OS identity, private terminal and Linux procfs are required;
this does not protect against someone controlling that account.

## Select the exact snapshot independently

New `h2-backup` invocations print a 64-character lowercase hexadecimal
`Snapshot ID` returned directly from snapshot creation. Record this identifier
in a trusted backup inventory **separate from the snapshot directory**, along
with its intended database and backup time. Do not obtain the expected ID
from the directory presented for recovery.

Use that recorded ID to select the intended snapshot:

```text
openveyra manage recovery h2-verify <snapshot-dir> --snapshot-id <id>
openveyra manage recovery h2-check <snapshot-dir> <existing-private-work-dir> --snapshot-id <id> [--db-user <user>]
openveyra manage recovery h2-restore <snapshot-dir> <new-db-dir> openveyra --snapshot-id <id> [--db-user <user>]
openveyra manage recovery h2-upgrade-copy <snapshot-dir> <new-db-dir> openveyra --snapshot-id <id> [--db-user <user>]
```

With a selected ID, verification and authenticated extraction require the
same authenticated manifest to match that exact ID. A different otherwise
valid snapshot authenticated with the same key is refused, and no database
is published. The ID names the authenticated file contents, not a unique
backup event or a timestamp. It is not an encryption key, a freshness
certificate or proof of database health. Without the optional
`--snapshot-id` flag, existing invocations remain compatible: they check
authentication and integrity but do not establish that the independently
intended snapshot was selected. Older snapshots can still be used with a
separately trusted record of their authenticated identifier.

## Review local recovery receipts in Studio

The backup, verify, check, restore and upgrade-copy commands accept an
optional final `--json` flag (after any other options). Keep stdin and stdout
attached to a private interactive terminal so Java's hidden credential prompts
remain available. Do not redirect or pipe stdout: the command refuses when
its Java console is unavailable. After a successful operation, copy only the
single JSON receipt line into your trusted private record, not the terminal
transcript. For immediate review in Studio you may paste that line into the
appropriate protected field, without a line break, or import a private JSON file.
The bounded receipt contains only
`schemaVersion`, `kind`, `action`, `selection` and `snapshotId`. A backup
reports `CREATED` and the exact generated ID. An operation with an
independently supplied `--snapshot-id` reports `PINNED` and that verified
ID; an operation without the flag reports `UNPINNED` and a null ID. No
paths, passwords, database users, data, timestamps or error details are
included. No receipt is printed on refusal. If output fails after an
operation, inspect the destination before retrying: a missing receipt does
not prove that nothing changed. Keep the ID in a trusted inventory separate
from the snapshot; the report is not a key or freshness proof.

In Studio, open **Backup recovery**. Prepare an inert command template for
the operation, optionally selecting a separately provisioned Linux key
folder or custom H2 database user. Replace placeholders only in the local
terminal, with the collector stopped. The browser never runs a command.
Paste or import a separately retained backup creation receipt and the later
recovery result (each at most 1 KiB). The one-shot paste inputs clear immediately and
reject multiline or malformed content. Invalid replacement clears only the
selected slot, even if a previous file is still being read. Studio never reads
the clipboard itself, uploads receipts or saves them; protect the private
terminal and your own retained record independently. Studio compares the
exact ID only when the family matches and the result reports `PINNED`. The ID stays in memory,
is not displayed or inserted into a command, and data clears on exit or
disconnect. A matching pair is only a comparison of two unauthenticated
reports, not proof of authenticity, independent origin, current contents,
health or authorization to restore or cut over. A mismatched or unpinned
result cannot establish the same snapshot. Never derive the expected ID
from a directory presented for recovery or from an untrusted receipt.

## Exercise recovery without publishing a database

`h2-verify` authenticates the manifest and payload digests, but does not
prove that the H2 ZIP can be opened. Use `h2-check` after taking a trusted
backup to exercise the same authenticated staging, bounded ZIP extraction,
H2 credential validation and read-only schema checks as restore.
Choose an existing protected scratch directory outside the snapshot;
restore and upgrade destinations must also be outside that snapshot. An
invalid nested destination is refused before credentials are requested or
any staging directory (including a missing parent) is created.
Allow space for the staged archive and expanded database. The operation
does not open the original database or publish any database, and cleans
the temporary private workspaces even when verification fails. An abnormal
termination or filesystem cleanup failure can leave private staging data;
inspect and remove the abandoned workspace only after the process is stopped.

Check, restore and upgrade-copy all refuse to proceed unless the final
staging directory contains only the expected nonempty regular database file.
A directory, symlink or empty file in its place is INVALID_DATABASE. If that check fails, the CLI reports
fixed categories: TRACE, TEMP, LOCK, UNKNOWN, INVALID_DATABASE or MISSING_DATABASE. The
categories describe observed entries, not the underlying cause or proof of
an active writer. The fixed `phase=` label identifies the last completed recovery step (extraction,
closed schema check, Flyway history/migrate/validate, or final boundary). The exact-file
check runs after each such step and again before publication, so recovery stops at the
first observed unexpected entry. No sidecar contents, paths or database credentials are
reported. Retain the original snapshot and investigate the failed operation;
do not delete sidecars to force publication.
No arbitrary SQL or JDBC URL is accepted. Do not open snapshots from
untrusted database sources, even if authenticated locally. Successful
checks do not certify every stored record, application readiness, or
compatibility with future H2 versions.

## Change the local backup passphrase

Stop concurrent recovery operations and use
**openveyra manage recovery change-passphrase** in the owning OS account.
Enter the current passphrase and confirm a different new passphrase twice
in the hidden terminal prompts. This re-protects the same backup key with
fresh wrapping parameters, so existing snapshots stay verifiable. It does
not change a database password, restore data, or recover a lost key.
Back up the new protected key separately. Copies of the previous key file
remain valid with their original passphrases and must be protected accordingly.

## Upgrading from Community RC2 (embedded H2)

The V2 migration adds a tenant/sequence index for ordered fleet reads.
It does not modify the V1 migration or rewrite application payloads. The
collector applies Flyway migrations on startup. Do not point an older
binary at an upgraded database.

1. Quiesce writers, stop the collector and take an authenticated backup
   with the old binary. Verify it and preserve the recovery key separately.
2. With the new CLI, use h2-upgrade-copy to prepare a separate database
   before cutover. Supply an unused directory under an existing private local
   parent outside the snapshot. The command authenticates the snapshot,
   checks the staged H2 database and requires an existing V1 or V1+V2
   Flyway history. It uses only the bundled migrations, checks the resulting
   history and tenant/sequence index, then atomically publishes the closed
   copy. If migration fails, no database should be published. Never use
   untrusted H2 data. Ensure space for the ZIP and migration work files.
3. Point a single new collector at the new base, check health and inspect
   retained samples and audit events before allowing new traffic. No service
   or configuration change is made by the command. Keep the original
   database and snapshot. Do not point the old binary at the upgraded copy.
4. If rollback is needed, stop the new process. Retain its database for
   investigation. Restore the pre-upgrade snapshot into a **new** directory,
   verify permissions and point the previous release at the restored base.
   Data written after the backup will not be in that snapshot. Reconcile
   it separately before cutover; a rollback is not a reverse migration.

The Linux acceptance test builds the RC2 and candidate JARs from distinct
revisions. It uses disposable synthetic data and a private terminal for
the real recovery prompts. It verifies both sides of the transition, a
forced JVM termination with H2 WRITE_DELAY=0, refusal to overwrite existing
data, and detection of an altered backup. This is not a power-loss test,
a test of default delayed-write durability, or native package qualification.


Each private-copy Flyway history, migration, and validation step now owns its
actual acquired JDBC handles until the step ends. All handles are explicitly
closed before checking the staging directory, including when Flyway reports a
failure. A failed close prevents publication; it is not treated as a successful
schema check. Trace and other unexpected staging sidecars remain hard refusals.
During a migration step, the CLI additionally checks only the expected trace
entry at four lifecycle observations. A detected sidecar is refused immediately,
even if it might disappear during later connection closure; normal cleanup and
the strict final staging-file and closure gates still run on their existing
paths. The optional fixed diagnostic suffix describes the first observation
that detected the entry:

- `KEEPER_OPENED`: the staged keeper connection and identity are established.
- `FLYWAY_RETURNED`: Flyway returned, before closing remaining scoped handles.
- `SCOPE_CLOSED`: the acquired JDBC connection scope has closed.
- `KEEPER_CLOSED`: the keeper and its closure proof have completed.

These are observation points, not evidence of which process or engine operation
wrote the trace. H2 can report an abandoned connection from another database
when opening its next connection in the JVM. No trace file content, path,
SQL text or credentials are inspected or printed by these observations.
A trace detected only by the existing final staging boundary still fails.
The underlying intermittent H2 trace cause remains unconfirmed.

After the writable migration step, Flyway validation and final history inspection
open only that same authenticated private copy using H2's physical read-only
access. The actual embedded database and file store must report read-only;
each additional scoped Flyway connection must belong to the same staged keeper
database. A refused connection is closed and cannot be retried. There is no
read-write fallback, change to checksum or history validation, or reduction in
the final index, closure and unexpected sidecar checks. Carrying a nonzero
close-delay observation from the writable migration into those read-only
phases uses the existing administrator-authorized normal shutdown, without
altering the persisted setting or granting rights. This avoids H2's normal
write/compaction work on the two validation-stage closes; it does not establish
the cause of all traces or guarantee that a read-only close cannot fail.

## Authenticated staged database closure

The recovery check, restore and upgrade-copy paths use an exclusively owned,
new private staged database. A persisted nonzero `DB_CLOSE_DELAY` can keep
that store open even after JDBC closes. Read-only H2 settings metadata may
not expose this delay. For the exact same embedded database identity in this
private workspace, recovery may perform normal H2 `SHUTDOWN` using the
provided user's existing admin rights, and only when that session is the sole
remaining one. The operation does not execute `SET DB_CLOSE_DELAY` or change
the stored setting; it never sends shutdown to the original source or to the
online backup primitive. Nonadmin delayed stores and uncertain identity,
closure or authorization are refused.

Before moving or deleting a staged database, recovery requires confirmed H2
store closure plus a nonblocking exclusive file-lock check, while retaining
the exact staging-file and unexpected sidecar checks. The extra store-close
observation waits at most two seconds; refusal leaves the private staged
workspace intact rather than unlinking an open database. A background observer
may remain until the stuck store or maintenance JVM exits. H2's own normal
JDBC close/SHUTDOWN is still synchronous; this is not a process-level deadline
or power-loss certification. On a closure refusal, the CLI reports a fixed
redacted warning; stop the maintenance process before inspecting or removing
any abandoned private staging. No success or publication is authorized on
uncertain closure. The original online backup lifecycle is separate.
