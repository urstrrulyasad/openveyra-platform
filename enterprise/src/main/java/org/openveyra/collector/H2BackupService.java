package org.openveyra.collector;

import org.openveyra.security.RecoveryManager;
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

/**
 * Consistent online backup and verified restore service for standalone embedded H2 databases.
 * Uses H2's native {@code BACKUP TO} command so backups remain consistent even while the database
 * is actively serving traffic — never copies a live mutable {@code .mv.db} file directly.
 */
final class H2BackupService {
    private static final String BACKUP_ZIP = "openveyra-h2-online.zip";

    private H2BackupService() {}

    static Map<String, String> createOnlineBackup(JdbcTemplate jdbc, Path snapshotDir, SecretKey macKey) throws IOException {
        Files.createDirectories(snapshotDir);
        Path stagingZip = Files.createTempFile("openveyra-h2-bak-", ".zip");
        try {
            // H2 executes consistent online backup into stagingZip while connections stay open.
            String safePath = stagingZip.toAbsolutePath().normalize().toString().replace("'", "''");
            jdbc.execute("BACKUP TO '" + safePath + "'");
            Path namedZip = stagingZip.resolveSibling(BACKUP_ZIP);
            Files.deleteIfExists(namedZip);
            Files.move(stagingZip, namedZip);
            try {
                return RecoveryManager.createAuthenticatedSnapshot(snapshotDir, List.of(namedZip), macKey);
            } finally {
                Files.deleteIfExists(namedZip);
            }
        } finally {
            Files.deleteIfExists(stagingZip);
        }
    }

    static void restoreOnlineBackup(Path snapshotDir, Path targetDbDir, String dbName, SecretKey macKey)
            throws IOException, SQLException {
        Path stagingDir = Files.createTempDirectory("openveyra-h2-restore-");
        try {
            RecoveryManager.restoreAuthenticatedSnapshot(snapshotDir, stagingDir, macKey);
            Path backupZip = stagingDir.resolve(BACKUP_ZIP);
            Files.createDirectories(targetDbDir);
            org.h2.tools.Restore.execute(backupZip.toAbsolutePath().toString(),
                    targetDbDir.toAbsolutePath().toString(), dbName);
            // Verify restored database opens cleanly and responds to SQL health query.
            String url = "jdbc:h2:file:" + targetDbDir.resolve(dbName).toAbsolutePath().normalize() + ";AUTO_SERVER=FALSE";
            try (Connection conn = DriverManager.getConnection(url, "sa", "");
                 Statement st = conn.createStatement()) {
                st.executeQuery("SELECT 1").close();
            }
        } finally {
            try (var walk = Files.walk(stagingDir)) {
                walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                    try { Files.deleteIfExists(p); } catch (IOException ignored) {}
                });
            }
        }
    }
}
