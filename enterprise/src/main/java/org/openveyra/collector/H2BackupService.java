package org.openveyra.collector;

import org.openveyra.security.FileVaultStore;
import org.openveyra.security.RecoveryManager;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipFile;

/** Consistent online H2 backup and offline restore into a new private directory. */
final class H2BackupService {
    private static final String BACKUP_ZIP = "openveyra-h2-online.zip";
    // Finite local safety bound; large production stores need separate qualification.
    private static final long MAX_RESTORE_BYTES = 16L * 1024 * 1024 * 1024;

    private H2BackupService() {}

    static Map<String, String> createOnlineBackup(JdbcTemplate jdbc, Path snapshotDir, SecretKey macKey) throws IOException {
        requireKey(macKey);
        Path target = snapshotDir.toAbsolutePath().normalize();
        if (target.getParent() == null || Files.exists(target, java.nio.file.LinkOption.NOFOLLOW_LINKS))
            throw new SecurityException("Backup destination must be new");
        // Never use a shared predictable filename or a copy of a live .mv.db file.
        Path workspace = RecoveryManager.createPrivateWorkspace(target.getParent());
        try {
            Path zip = workspace.resolve(BACKUP_ZIP);
            String safePath = zip.toString().replace("'", "''");
            jdbc.execute((ConnectionCallback<Void>) connection -> {
                String url = connection.getMetaData().getURL();
                if (url == null || !url.startsWith("jdbc:h2:file:"))
                    throw new SQLException("Only local file-based embedded H2 can be backed up");
                verifyOpenVeyraSchema(connection);
                try (Statement st = connection.createStatement()) {
                    st.execute("BACKUP TO '" + safePath + "'");
                }
                return null;
            });
            FileVaultStore.restrictOwnerOnly(zip);
            try (ZipFile archive = new ZipFile(zip.toFile())) {
                singleMvEntry(archive);
            }
            return RecoveryManager.createAuthenticatedSnapshot(target, List.of(zip), macKey);
        } finally {
            deleteWorkspace(workspace);
        }
    }

    static void restoreOnlineBackup(Path snapshotDir, Path targetDbDir, String dbName, SecretKey macKey)
            throws IOException, SQLException {
        restoreOnlineBackup(snapshotDir, targetDbDir, dbName, macKey, "sa", "");
    }

    static void restoreOnlineBackup(Path snapshotDir, Path targetDbDir, String dbName, SecretKey macKey,
                                    String dbUser, String dbPassword) throws IOException, SQLException {
        requireKey(macKey);
        if (dbUser == null || !dbUser.matches("[a-zA-Z0-9_.-]{1,64}") || dbPassword == null
                || dbPassword.length() > 4096) throw new SecurityException("Invalid database credentials");
        if (dbName == null || !dbName.matches("[a-zA-Z0-9_-]{1,80}"))
            throw new SecurityException("Invalid database base name");
        Path target = targetDbDir.toAbsolutePath().normalize();
        if (target.getParent() == null || Files.exists(target, java.nio.file.LinkOption.NOFOLLOW_LINKS))
            throw new SecurityException("Restore destination must be new and offline");
        if (target.toString().contains(";"))
            throw new SecurityException("Invalid database path");
        Path workspace = RecoveryManager.createPrivateWorkspace(target.getParent());
        Path database = null;
        try {
            Path verified = workspace.resolve("verified");
            RecoveryManager.restoreAuthenticatedSnapshot(snapshotDir, verified, macKey);
            try (var files = Files.list(verified)) {
                if (!files.map(p -> p.getFileName().toString()).toList().equals(List.of(BACKUP_ZIP)))
                    throw new SecurityException("Expected exactly one authenticated H2 backup ZIP");
            }
            database = RecoveryManager.createPrivateWorkspace(target.getParent());
            Path dbFile = database.resolve(dbName + ".mv.db");
            extractSingleMvStore(verified.resolve(BACKUP_ZIP), dbFile);
            FileVaultStore.restrictOwnerOnly(dbFile);
            // IFEXISTS prevents a malformed archive from being accepted as a newly created empty database.
            String url = "jdbc:h2:file:" + database.resolve(dbName)
                    + ";IFEXISTS=TRUE;AUTO_SERVER=FALSE;ACCESS_MODE_DATA=r";
            try (Connection conn = DriverManager.getConnection(url, dbUser, dbPassword)) {
                verifyOpenVeyraSchema(conn);
            }
            RecoveryManager.publishNewDirectory(database, target);
        } finally {
            try {
                if (database != null) deleteWorkspace(database);
            } finally {
                deleteWorkspace(workspace);
            }
        }
    }

    /** Extract only the one MVStore database into a fixed, locally chosen name. */
    private static void extractSingleMvStore(Path archive, Path dbFile) throws IOException {
        try (ZipFile zip = new ZipFile(archive.toFile())) {
            var entry = singleMvEntry(zip);
            long copied = 0;
            java.util.zip.CRC32 crc = new java.util.zip.CRC32();
            try (var input = zip.getInputStream(entry);
                 var output = Files.newOutputStream(dbFile, java.nio.file.StandardOpenOption.CREATE_NEW)) {
                byte[] buffer = new byte[64 * 1024];
                int n;
                while ((n = input.read(buffer)) != -1) {
                    copied += n;
                    if (copied > MAX_RESTORE_BYTES || copied > entry.getSize())
                        throw new SecurityException("H2 backup expansion exceeds declared size or limit");
                    crc.update(buffer, 0, n);
                    output.write(buffer, 0, n);
                }
            }
            if (copied != entry.getSize() || crc.getValue() != entry.getCrc())
                throw new SecurityException("Truncated or corrupt H2 backup");
        }
    }

    private static java.util.zip.ZipEntry singleMvEntry(ZipFile zip) {
        var entries = zip.entries();
        if (!entries.hasMoreElements()) throw new SecurityException("Empty H2 backup archive");
        var entry = entries.nextElement();
        if (entries.hasMoreElements() || entry.isDirectory()
                || !entry.getName().matches("[a-zA-Z0-9_.-]{1,240}\\.mv\\.db")
                || entry.getSize() <= 0 || entry.getSize() > MAX_RESTORE_BYTES)
            throw new SecurityException("Unsupported or oversized H2 backup archive");
        return entry;
    }

    private static void verifyOpenVeyraSchema(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            statement.executeQuery("SELECT tenant_id, instance_id, payload FROM telemetry_sample WHERE 1=0").close();
            statement.executeQuery("SELECT tenant_id, role_name, action FROM telemetry_audit WHERE 1=0").close();
        }
    }

    private static void requireKey(SecretKey key) {
        if (key == null) throw new SecurityException("H2 backup requires an authentication key");
    }

    private static void deleteWorkspace(Path path) throws IOException {
        if (!Files.exists(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)) return;
        try (var walk = Files.walk(path)) {
            for (Path entry : walk.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(entry);
        }
    }
}
