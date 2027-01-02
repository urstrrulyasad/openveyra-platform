package org.openveyra.collector;

import org.openveyra.security.HeadlessKeyFileProtector;
import org.openveyra.security.RecoveryManager;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import javax.crypto.spec.SecretKeySpec;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Arrays;

/** Local operator-only maintenance of an existing stopped embedded H2 database. No HTTP endpoint. */
final class LocalH2RecoveryCommand {
    @FunctionalInterface interface SecretPrompt { char[] read(String label); }

    static int main(String[] args) {
        var console = System.console();
        return run(args, Path.of(System.getProperty("user.home"), ".openveyra", "recovery", "master.key"),
                console == null ? null : label -> console.readPassword("%s", label), System.out, System.err);
    }

    static int run(String[] args, Path keyFile, SecretPrompt prompt, PrintStream out, PrintStream err) {
        if (args.length > 0 && args[0].startsWith("config-"))
            return LocalConfigRecovery.run(args, keyFile.resolveSibling("config.key"), prompt, out, err);
        char[] passphrase = null, confirm = null, dbPassword = null;
        byte[] rawKey = null;
        String phase = "arguments";
        try {
            if (args.length == 0 || args.length == 1 && "--help".equals(args[0])) {
                LocalConfigRecovery.usage(out);
                out.println("openveyra manage recovery h2-backup <database-base> <new-snapshot-dir> [--db-user <user>]");
                out.println("openveyra manage recovery change-passphrase");
                out.println("Linux H2 commands and change-passphrase: optional --key-dir <absolute-private-directory>");
                out.println("H2 backup, verify, check, restore and upgrade-copy: optionally append --json for a success receipt");
                out.println("Keep an interactive terminal (no stdout redirection); copy only the success JSON line to a private file.");
                out.println("openveyra manage recovery h2-verify <snapshot-dir> [--snapshot-id <id>]");
                out.println("openveyra manage recovery h2-check <snapshot-dir> <existing-private-work-dir> [--db-user <user>] [--snapshot-id <id>]");
                out.println("openveyra manage recovery h2-upgrade-copy <snapshot-dir> <new-db-dir> <db-name> [--db-user <user>] [--snapshot-id <id>]");
                out.println("openveyra manage recovery h2-restore <snapshot-dir> <new-db-dir> <db-name> [--db-user <user>] [--snapshot-id <id>]");
                return 0;
            }
            boolean json = args.length >= 2 && "--json".equals(args[args.length-1]);
            if (json) args = Arrays.copyOf(args,args.length-1);
            String action = args[0];
            int positional = switch (action) {
                case "h2-backup", "h2-check" -> 3;
                case "h2-verify" -> 2;
                case "change-passphrase" -> 1;
                case "h2-restore", "h2-upgrade-copy" -> 4;
                default -> throw new IllegalArgumentException("Invalid recovery action");
            };
            boolean change = "change-passphrase".equals(action);
            if (change && json) throw new IllegalArgumentException("Passphrase changes have no receipt");
            String dbUser = "sa", snapshotId = null, keyDir = null;
            if (args.length < positional || (args.length - positional) % 2 != 0)
                throw new IllegalArgumentException("Invalid recovery arguments");
            boolean userSelected = false;
            for (int i = positional; i < args.length; i += 2) {
                String value = args[i + 1];
                if ("--key-dir".equals(args[i]) && keyDir == null) {
                    keyDir = value;
                } else if (!change && "--db-user".equals(args[i]) && !action.equals("h2-verify") && !userSelected) {
                    if (!value.matches("[A-Za-z0-9_.-]{1,64}") || value.startsWith("--"))
                        throw new IllegalArgumentException("Invalid database user");
                    dbUser = value;
                    userSelected = true;
                } else if (!change && "--snapshot-id".equals(args[i]) && !action.equals("h2-backup") && snapshotId == null) {
                    if (!value.matches("[0-9a-f]{64}")) throw new IllegalArgumentException("Invalid snapshot ID");
                    snapshotId = value;
                } else throw new IllegalArgumentException("Invalid or duplicate recovery option");
            }
            if (change) {
                phase = "key-directory";
                if (keyDir != null) keyFile = H2KeyDirectory.select(keyDir, false);
                return ChangePassphrase.run(keyFile, prompt == null ? null : prompt::read, out, err);
            }
            Path first = path(args[1]);
            Path second = positional >= 3 ? path(args[2]) : null;
            phase = "database-path";
            if ("h2-backup".equals(action)) first = existingDatabase(first);
            phase = "destination";
            if ("h2-check".equals(action)) {
                if (!Files.isDirectory(second, LinkOption.NOFOLLOW_LINKS))
                    throw new SecurityException("Existing private work directory required");
            } else if (second != null && Files.exists(second, LinkOption.NOFOLLOW_LINKS))
                throw new SecurityException("Destination already exists");
            if ("h2-check".equals(action)) RecoveryManager.requireSeparateRestoreParent(first, second);
            else if (positional == 4) RecoveryManager.requireSeparateRestoreParent(first, second.getParent());
            if (positional == 4 && !args[3].matches("[a-zA-Z0-9_-]{1,80}"))
                throw new SecurityException("Invalid database name");
            if (keyDir != null) {
                phase = "key-directory";
                boolean backup = "h2-backup".equals(action);
                keyFile = H2KeyDirectory.select(keyDir, backup, backup ? first.getParent() : first, second);
            }
            if (prompt == null) {
                err.println("An interactive local terminal is required for recovery key and database passwords.");
                return 2;
            }
            phase = "recovery-key";
            passphrase = prompt.read("Recovery key passphrase (12+ characters): ");
            if (passphrase == null || passphrase.length < 12 || passphrase.length > 4096) return 2;
            if ("h2-backup".equals(action) && !Files.exists(keyFile, LinkOption.NOFOLLOW_LINKS)) {
                confirm = prompt.read("Confirm new recovery passphrase: ");
                if (!Arrays.equals(passphrase, confirm)) return 2;
            }
            try (var protector = new HeadlessKeyFileProtector(keyFile, passphrase)) {
                rawKey = protector.unlockOrCreate("h2-backup".equals(action)).getEncoded();
                var macKey = new SecretKeySpec(rawKey, "HmacSHA256");
                if ("h2-verify".equals(action)) {
                    phase = "snapshot-verification";
                    boolean verified = snapshotId == null
                            ? RecoveryManager.verifyAuthenticatedSnapshot(first, macKey)
                            : RecoveryManager.verifyPinnedSnapshot(first, macKey, snapshotId);
                    if (json) {
                        if (verified) RecoveryReceipt.write(out,RecoveryReceipt.Action.H2_VERIFY,snapshotId);
                        else err.println("Snapshot integrity verification refused.");
                    } else out.println(verified ? "Authenticated snapshot integrity verified." : "Snapshot integrity verification refused.");
                    return verified && !out.checkError() ? 0 : 2;
                }
                phase = "database-password";
                dbPassword = prompt.read("H2 database password (empty only if configured empty): ");
                if (dbPassword == null || dbPassword.length > 4096) return 2;
                String password = new String(dbPassword); // JDBC requires a String; never printed or passed to a process
                if ("h2-backup".equals(action)) {
                    // No AUTO_SERVER or H2 URL option injection. An existing service's
                    // exclusive file lock refuses this direct offline connection.
                    var source = new DriverManagerDataSource("jdbc:h2:file:" + first + ";IFEXISTS=TRUE;AUTO_SERVER=FALSE",
                            dbUser, password);
                    phase = "authenticated-backup";
                    String createdId = H2BackupService.createOnlineBackup(new JdbcTemplate(source), second, macKey);
                    if (json) RecoveryReceipt.write(out,RecoveryReceipt.Action.H2_BACKUP,createdId);
                    else {
                        out.println("Authenticated embedded H2 snapshot created. Contents are not encrypted; store securely.");
                        out.println("Snapshot ID: " + createdId);
                        out.println("Record the ID separately from the snapshot; use --snapshot-id to select its exact contents.");
                    }
                } else if ("h2-check".equals(action)) {
                    phase = "authenticated-check";
                    H2BackupService.checkOnlineBackup(first, second, macKey, dbUser, password, snapshotId);
                    if (json) RecoveryReceipt.write(out,RecoveryReceipt.Action.H2_CHECK,snapshotId);
                    else out.println("Authenticated backup opened read-only in private staging and schema checked. No database published.");
                } else if ("h2-upgrade-copy".equals(action)) {
                    phase = "offline-schema-upgrade";
                    H2BackupService.upgradeCopy(first, second, args[3], macKey, dbUser, password, snapshotId);
                    if (json) RecoveryReceipt.write(out,RecoveryReceipt.Action.H2_UPGRADE_COPY,snapshotId);
                    else out.println("Verified upgraded copy published to a new offline directory. No live service was changed.");
                } else {
                    phase = "authenticated-restore";
                    H2BackupService.restoreOnlineBackup(first, second, args[3], macKey, dbUser, password, snapshotId);
                    if (json) RecoveryReceipt.write(out,RecoveryReceipt.Action.H2_RESTORE,snapshotId);
                    else out.println("Verified database restored to a new offline directory. No live service was changed.");
                }
                return out.checkError() ? 2 : 0;
            }
        } catch (Exception e) {
            // This final exception class constructs its message solely from fixed issue and phase enums.
            if (e instanceof H2BackupService.UnexpectedStagingContents staging)
                err.println(staging.getMessage());
            if (H2BackupService.closureUnconfirmed(e))
                err.println("Staged H2 closure not confirmed. Private staging may remain; stop the maintenance process before inspecting or removing it.");
            // Other database errors can include URL parameters or filesystem information.
            err.println("H2 recovery refused (" + phase + "). Check stopped service, paths, permissions, credentials and snapshot integrity.");
            return 2;
        } finally {
            for (char[] chars : new char[][]{passphrase, confirm, dbPassword})
                if (chars != null) Arrays.fill(chars, '\0');
            if (rawKey != null) Arrays.fill(rawKey, (byte)0);
        }
    }

    private static Path path(String raw) {
        if (raw == null || raw.isBlank() || raw.length() > 4096 || raw.indexOf(';') >= 0
                || raw.chars().anyMatch(c -> c < 32)) throw new IllegalArgumentException("Invalid recovery path");
        return Path.of(raw).toAbsolutePath().normalize();
    }

    static Path existingDatabase(Path base) throws Exception {
        base = base.toAbsolutePath().normalize();
        if (base.getParent() == null || base.getFileName() == null
                || !base.getFileName().toString().matches("[a-zA-Z0-9_-]{1,80}"))
            throw new SecurityException("Invalid database base");
        Path db = base.resolveSibling(base.getFileName() + ".mv.db");
        // Compare the canonical spelling both with and without following links.
        // Windows temporary paths can legitimately use DOS 8.3 aliases (e.g.
        // RUNNER~1); comparing the canonical result with the raw spelling
        // incorrectly rejected those paths. Still refuse symbolic links and
        // junction redirections, including intermediate path components.
        Path current = db.getRoot();
        for (Path component : db) {
            current = current.resolve(component);
            if (!Files.exists(current, LinkOption.NOFOLLOW_LINKS))
                throw new SecurityException("Database path does not exist");
            var attributes = Files.readAttributes(current, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (attributes.isSymbolicLink() || attributes.isOther())
                throw new SecurityException("Database path contains a symbolic link or special file");
        }
        if (!Files.isRegularFile(db, LinkOption.NOFOLLOW_LINKS))
            throw new SecurityException("Database must be an existing regular file");
        Path real = db.toRealPath();
        if (!real.equals(db.toRealPath(LinkOption.NOFOLLOW_LINKS)))
            throw new SecurityException("Database path contains a filesystem redirection");
        String name = real.getFileName().toString();
        if (!name.matches("[a-zA-Z0-9_-]{1,80}\\.mv\\.db"))
            throw new SecurityException("Invalid canonical database name");
        Path canonical = real.resolveSibling(name.substring(0, name.length() - ".mv.db".length()));
        // Revalidate after canonicalization: path aliases must not introduce
        // JDBC URL settings, control characters, or non-local device paths.
        Path checked = path(canonical.toString());
        if (checked.toString().startsWith("\\\\"))
            throw new SecurityException("Network or device database paths are not supported");
        return checked;
    }
}
