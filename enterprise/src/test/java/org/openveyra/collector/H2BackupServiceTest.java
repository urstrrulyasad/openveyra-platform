package org.openveyra.collector;

import org.flywaydb.core.Flyway;
import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class H2BackupServiceTest {
    @TempDir
    Path temp;

    @Test
    void onlineH2BackupAndAuthenticatedRestorePreserveConsistentState() throws Exception {
        Path liveDb = temp.resolve("live").resolve("openveyra");
        JdbcDataSource ds = new JdbcDataSource();
        ds.setURL("jdbc:h2:file:" + liveDb.toAbsolutePath() + ";AUTO_SERVER=FALSE");
        ds.setUser("sa");
        ds.setPassword("");
        Flyway.configure().dataSource(ds).locations("classpath:db/migration-h2").load().migrate();
        JdbcTemplate jdbc = new JdbcTemplate(ds);
        JdbcFleetStore store = new JdbcFleetStore(jdbc, false, 60_000L, 10, 10, 100);

        // JDBC metadata treats underscores as wildcards unless escaped.
        jdbc.execute("CREATE TABLE TELEMETRYXSAMPLE (OTHER INT)");
        long now = System.currentTimeMillis();
        String id1 = UUID.randomUUID().toString();
        String json1 = "{\"schemaVersion\":1,\"instanceId\":\"" + id1
                + "\",\"timestampEpochMs\":" + now
                + ",\"uptimeMs\":1000,\"heapUsedBytes\":100,\"heapCommittedBytes\":200,\"heapMaxBytes\":400,"
                + "\"liveThreads\":5,\"gcCollections\":1,\"gcCollectionTimeMs\":10,\"processCpuTimeNs\":1000}";
        assertTrue(store.save("alpha", Collector.parse(json1, now)));

        KeyGenerator kg = KeyGenerator.getInstance("HmacSHA256");
        SecretKey macKey = kg.generateKey();
        Path snapDir = temp.resolve("snapshot");
        // Online backup executed while liveDb remains open
        String snapshotId = H2BackupService.createOnlineBackup(jdbc, snapDir, macKey);
        assertTrue(snapshotId.matches("[0-9a-f]{64}"));
        assertTrue(org.openveyra.security.RecoveryManager.verifyPinnedSnapshot(snapDir, macKey, snapshotId));

        // Mutate live DB AFTER backup
        String id2 = UUID.randomUUID().toString();
        String json2 = json1.replace(id1, id2);
        assertTrue(store.save("alpha", Collector.parse(json2, now + 1000)));
        assertTrue(store.snapshot("alpha").contains(id2));

        // Reject an invalid nested target before touching the authenticated
        // snapshot. The previous final verification would only refuse after
        // creating private staging under this directory.
        for (Path inside : java.util.List.of(snapDir.resolve("nested"), snapDir.resolve("missing/nested"))) {
            assertEquals("Expected separate protected restore parent",
                    assertThrows(SecurityException.class, () ->
                            H2BackupService.restoreOnlineBackup(snapDir, inside, "openveyra", macKey)).getMessage());
            assertFalse(Files.exists(inside));
        }
        assertFalse(Files.exists(snapDir.resolve("missing")));
        assertTrue(org.openveyra.security.RecoveryManager.verifyPinnedSnapshot(snapDir, macKey, snapshotId));

        // Restore into clean target dir and confirm exact point-in-time consistency (id1 present, id2 absent)
        Path restoreDir = temp.resolve("restored");
        H2BackupService.restoreOnlineBackup(snapDir, restoreDir, "openveyra", macKey);

        try (var files = Files.list(restoreDir)) {
            assertEquals(java.util.List.of(restoreDir.resolve("openveyra.mv.db")), files.toList());
        }
        Path scratch = Files.createDirectory(temp.resolve("check-only"));
        H2BackupService.checkOnlineBackup(snapDir, scratch, macKey, "sa", "", snapshotId);
        try (var files = Files.list(scratch)) { assertEquals(0, files.count()); }

        JdbcDataSource restoredDs = new JdbcDataSource();
        restoredDs.setURL("jdbc:h2:file:" + restoreDir.resolve("openveyra").toAbsolutePath() + ";AUTO_SERVER=FALSE");
        restoredDs.setUser("sa");
        restoredDs.setPassword("");
        JdbcFleetStore restoredStore = new JdbcFleetStore(new JdbcTemplate(restoredDs), false, 60_000L, 10, 10, 100);
        String restoredSnap = restoredStore.snapshot("alpha");
        assertTrue(restoredSnap.contains(id1));
        assertFalse(restoredSnap.contains(id2));

        // Wrong HMAC key must reject restore
        SecretKey wrongKey = kg.generateKey();
        assertThrows(SecurityException.class,
                () -> H2BackupService.restoreOnlineBackup(snapDir, temp.resolve("bad"), "openveyra", wrongKey));
    }

    @Test void authenticatedArchiveWithViewsInsteadOfBaseTablesIsRefused() throws Exception {
        // No externally supplied SQL or scripts. Construct a local schema fixture explicitly.
        Path archive = temp.resolve("openveyra-h2-online.zip");
        try (var conn = java.sql.DriverManager.getConnection("jdbc:h2:file:" + temp.resolve("fixture"), "sa", "");
             var statement = conn.createStatement()) {
            statement.execute("CREATE VIEW TELEMETRY_SAMPLE AS SELECT CAST(1 AS BIGINT) SEQ, "
                    + "'local' TENANT_ID, CAST('00000000-0000-0000-0000-000000000001' AS UUID) INSTANCE_ID, CAST(1 AS BIGINT) RECEIVED_MS, '{}' PAYLOAD");
            statement.execute("CREATE TABLE TELEMETRY_AUDIT(SEQ BIGINT, TENANT_ID VARCHAR, OCCURRED_MS BIGINT,"
                    + "ROLE_NAME VARCHAR, ACTION VARCHAR, INSTANCE_ID UUID)");
            statement.execute("BACKUP TO '" + archive.toString().replace("'", "''") + "'");
        }
        org.openveyra.security.FileVaultStore.restrictOwnerOnly(archive);
        SecretKey key = KeyGenerator.getInstance("HmacSHA256").generateKey();
        Path snapshot = temp.resolve("snapshot");
        org.openveyra.security.RecoveryManager.createAuthenticatedSnapshot(snapshot, java.util.List.of(archive), key);
        assertTrue(org.openveyra.security.RecoveryManager.verifyAuthenticatedSnapshot(snapshot, key));
        Path scratch = java.nio.file.Files.createDirectory(temp.resolve("scratch"));
        assertThrows(java.sql.SQLException.class,
                () -> H2BackupService.checkOnlineBackup(snapshot, scratch, key, "sa", ""));
        try (var entries = java.nio.file.Files.list(scratch)) { assertEquals(0L, entries.count()); }
        Path target = temp.resolve("destination");
        assertThrows(java.sql.SQLException.class,
                () -> H2BackupService.restoreOnlineBackup(snapshot, target, "openveyra", key));
        assertFalse(java.nio.file.Files.exists(target));
    }

    @Test
    void backupRestoreRefusesNullKeyExistingTargetAndUnsafeArchive() throws Exception {
        SecretKey key = KeyGenerator.getInstance("HmacSHA256").generateKey();
        Path existing = java.nio.file.Files.createDirectory(temp.resolve("existing"));
        java.nio.file.Files.writeString(existing.resolve("keep"), "unchanged");
        assertThrows(SecurityException.class, () ->
                H2BackupService.createOnlineBackup(null, temp.resolve("unauthenticated"), null));
        assertThrows(SecurityException.class, () ->
                H2BackupService.restoreOnlineBackup(temp.resolve("missing"), existing, "openveyra", key));
        assertEquals("unchanged", java.nio.file.Files.readString(existing.resolve("keep")));

        Path zip = temp.resolve("openveyra-h2-online.zip");
        try (var out = new java.util.zip.ZipOutputStream(java.nio.file.Files.newOutputStream(zip))) {
            out.putNextEntry(new java.util.zip.ZipEntry("../untrusted.mv.db"));
            out.write(new byte[]{1, 2, 3});
            out.closeEntry();
        }
        Path snapshot = temp.resolve("signed");
        org.openveyra.security.RecoveryManager.createAuthenticatedSnapshot(snapshot, java.util.List.of(zip), key);
        Path scratch = java.nio.file.Files.createDirectory(temp.resolve("scratch"));
        assertThrows(SecurityException.class, () ->
                H2BackupService.checkOnlineBackup(snapshot, scratch, key, "sa", ""));
        try (var contents = java.nio.file.Files.list(scratch)) { assertEquals(0L,contents.count()); }
        Path target = temp.resolve("rejected");
        assertThrows(SecurityException.class, () ->
                H2BackupService.restoreOnlineBackup(snapshot, target, "openveyra", key));
        assertFalse(java.nio.file.Files.exists(target));
        assertFalse(java.nio.file.Files.exists(temp.resolve("untrusted.mv.db")));
        assertThrows(SecurityException.class, () ->
                H2BackupService.restoreOnlineBackup(snapshot, target, "openveyra;IFEXISTS=FALSE", key));
    }
}
