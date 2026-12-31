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
        char[] passphrase = null, confirm = null, dbPassword = null;
        byte[] rawKey = null;
        try {
            if (args.length == 0 || args.length == 1 && "--help".equals(args[0])) {
                out.println("openveyra manage recovery h2-backup <database-base> <new-snapshot-dir> [--db-user <user>]");
                out.println("openveyra manage recovery h2-verify <snapshot-dir>");
                out.println("openveyra manage recovery h2-restore <snapshot-dir> <new-db-dir> <db-name> [--db-user <user>]");
                return 0;
            }
            String action = args[0];
            int positional = switch (action) {
                case "h2-backup" -> 3;
                case "h2-verify" -> 2;
                case "h2-restore" -> 4;
                default -> throw new IllegalArgumentException("Invalid recovery action");
            };
            String dbUser = "sa";
            if (args.length != positional) {
                if (action.equals("h2-verify") || args.length != positional + 2 || !"--db-user".equals(args[positional]))
                    throw new IllegalArgumentException("Invalid recovery arguments");
                dbUser = args[positional + 1];
            }
            if (!dbUser.matches("[A-Za-z0-9_.-]{1,64}")) throw new IllegalArgumentException("Invalid database user");
            Path first = path(args[1]);
            Path second = positional >= 3 ? path(args[2]) : null;
            if ("h2-backup".equals(action)) first = existingDatabase(first);
            if (second != null && Files.exists(second, LinkOption.NOFOLLOW_LINKS))
                throw new SecurityException("Destination already exists");
            if ("h2-restore".equals(action) && !args[3].matches("[a-zA-Z0-9_-]{1,80}"))
                throw new SecurityException("Invalid database name");
            if (prompt == null) {
                err.println("An interactive local terminal is required for recovery key and database passwords.");
                return 2;
            }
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
                    boolean verified = RecoveryManager.verifyAuthenticatedSnapshot(first, macKey);
                    out.println(verified ? "Authenticated snapshot integrity verified." : "Snapshot integrity verification refused.");
                    return verified ? 0 : 2;
                }
                dbPassword = prompt.read("H2 database password (empty only if configured empty): ");
                if (dbPassword == null || dbPassword.length > 4096) return 2;
                String password = new String(dbPassword); // JDBC requires a String; never printed or passed to a process
                if ("h2-backup".equals(action)) {
                    // No AUTO_SERVER or H2 URL option injection. An existing service's
                    // exclusive file lock refuses this direct offline connection.
                    var source = new DriverManagerDataSource("jdbc:h2:file:" + first + ";IFEXISTS=TRUE;AUTO_SERVER=FALSE",
                            dbUser, password);
                    H2BackupService.createOnlineBackup(new JdbcTemplate(source), second, macKey);
                    out.println("Authenticated embedded H2 snapshot created. Contents are not encrypted; store securely.");
                } else {
                    H2BackupService.restoreOnlineBackup(first, second, args[3], macKey, dbUser, password);
                    out.println("Verified database restored to a new offline directory. No live service was changed.");
                }
                return 0;
            }
        } catch (Exception e) {
            // Database errors can include URL parameters or filesystem information.
            err.println("H2 recovery refused. Check stopped service, paths, permissions, credentials and snapshot integrity.");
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

    private static Path existingDatabase(Path base) throws Exception {
        if (base.getParent() == null || base.getFileName() == null
                || !base.getFileName().toString().matches("[a-zA-Z0-9_-]{1,80}"))
            throw new SecurityException("Invalid database base");
        Path db = base.resolveSibling(base.getFileName() + ".mv.db");
        if (Files.isSymbolicLink(db) || !Files.isRegularFile(db, LinkOption.NOFOLLOW_LINKS)
                || !db.toRealPath().equals(db)) throw new SecurityException("Database must be an existing regular file without links");
        return base;
    }
}
