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
openveyra manage recovery h2-restore <snapshot-dir> <new-db-dir> openveyra
```

On Linux use the version-specific command (for example `openveyra-21`).
A non-default H2 database user can be selected with `--db-user <user>` in
the backup and restore commands. The database password and recovery passphrase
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
