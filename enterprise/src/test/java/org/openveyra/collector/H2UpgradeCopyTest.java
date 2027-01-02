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
import java.sql.SQLException;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class H2UpgradeCopyTest {
    @TempDir Path root;

    private static JdbcDataSource database(Path file) {
        var db = new JdbcDataSource();
        db.setURL("jdbc:h2:file:" + file + ";AUTO_SERVER=FALSE");
        db.setUser("operator");
        db.setPassword("fixture-only");
        return db;
    }

    private SecretKey snapshot(String version, String edit) throws Exception {
        var db = database(root.resolve("original"));
        Flyway.configure().dataSource(db).locations("classpath:db/migration-h2").target(version).load().migrate();
        var jdbc = new JdbcTemplate(db);
        jdbc.update("INSERT INTO telemetry_audit(tenant_id,occurred_ms,role_name,action) VALUES('alpha',123,'test','sample')");
        if (edit != null) jdbc.execute(edit);
        SecretKey key = KeyGenerator.getInstance("HmacSHA256").generateKey();
        H2BackupService.createOnlineBackup(jdbc,root.resolve("snapshot"),key);
        return key;
    }

    private void prepare(SecretKey key) throws Exception {
        H2BackupService.upgradeCopy(root.resolve("snapshot"),root.resolve("ready"),"openveyra",
                key,"operator","fixture-only");
    }

    @Test void upgradesV1InPrivateStagingAndPreservesOriginalBytes() throws Exception {
        var key = snapshot("1",null);
        Path file = root.resolve("original.mv.db");
        byte[] before = Files.readAllBytes(file);
        prepare(key);
        assertArrayEquals(before,Files.readAllBytes(file));
        var copy = new JdbcTemplate(database(root.resolve("ready/openveyra")));
        // Flyway also records the history-table creation event, which has no version.
        assertEquals(List.of("1","2"),copy.queryForList("SELECT \"version\" FROM \"flyway_schema_history\" "
                + "WHERE \"success\" AND \"version\" IS NOT NULL ORDER BY \"installed_rank\"",String.class));
        assertEquals("alpha",copy.queryForObject("SELECT tenant_id FROM telemetry_audit",String.class));
        assertThrows(SecurityException.class,() -> prepare(key));
        assertArrayEquals(before,Files.readAllBytes(file));
    }

    @Test void neverStagesOrPublishesInsideTheBackup() throws Exception {
        var key = snapshot("1",null);
        Path snap = root.resolve("snapshot");
        assertThrows(SecurityException.class,() -> H2BackupService.upgradeCopy(snap,snap.resolve("changed"),
                "openveyra",key,"operator","fixture-only"));
        assertFalse(Files.exists(snap.resolve("changed")));
        assertTrue(org.openveyra.security.RecoveryManager.verifyAuthenticatedSnapshot(snap,key));
    }

    @Test void stagingDiagnosticsRefuseEveryUnexpectedEntryWithoutExposingNamesOrChangingFiles() throws Exception {
        Path stage = Files.createDirectory(root.resolve("private-stage"));
        Path db = Files.writeString(stage.resolve("private-db.mv.db"), "private-data");
        H2BackupService.requireExactStagingContents(stage, db);
        for (String name : List.of("private-db.trace.db", "private-db.934.temp.db", "private-db.mv.db.tempFile",
                "private-db.mv.db.newFile", "private-db.lock.db", "private-unrecognized")) {
            Files.writeString(stage.resolve(name), "private-secret");
        }
        var failure = assertThrows(H2BackupService.UnexpectedStagingContents.class,
                () -> H2BackupService.requireExactStagingContents(stage, db));
        assertEquals("Unexpected staging contents: [TRACE, TEMP, LOCK, UNKNOWN]", failure.getMessage());
        try (var entries = Files.list(stage)) { assertEquals(7, entries.count()); }
        assertEquals("private-data", Files.readString(db));
        Files.delete(db);
        assertEquals("Unexpected staging contents: [MISSING_DATABASE, TRACE, TEMP, LOCK, UNKNOWN]",
                assertThrows(H2BackupService.UnexpectedStagingContents.class,
                        () -> H2BackupService.requireExactStagingContents(stage, db)).getMessage());
    }

    @Test void eachClosedPhaseRefusesTraceWithFixedPhaseAndNoPrivateData() throws Exception {
        Path stage = Files.createDirectory(root.resolve("private-stage"));
        Path db = Files.writeString(stage.resolve("private-db.mv.db"), "private-data");
        for (var phase : H2BackupService.StagingPhase.values())
            H2BackupService.requireExactStagingContents(stage, db, phase);
        Path trace = Files.writeString(stage.resolve("private-db.trace.db"), "private-secret");
        for (var phase : H2BackupService.StagingPhase.values()) {
            var refusal = assertThrows(H2BackupService.UnexpectedStagingContents.class,
                    () -> H2BackupService.requireExactStagingContents(stage, db, phase));
            assertEquals("Unexpected staging contents: [TRACE]; phase=" + phase, refusal.getMessage());
            assertEquals("private-secret", Files.readString(trace));
            assertEquals("private-data", Files.readString(db));
        }
    }

    @Test void refusesDirectoryOrEmptyFileUnderTheExpectedName() throws Exception {
        Path stage = Files.createDirectory(root.resolve("isolated"));
        Path db = Files.createDirectory(stage.resolve("private.mv.db"));
        for (int attempt = 0; attempt < 2; attempt++) {
            if (attempt == 1) {
                Files.delete(db);
                Files.createFile(db);
            }
            var refusal = assertThrows(H2BackupService.UnexpectedStagingContents.class,
                    () -> H2BackupService.requireExactStagingContents(stage, db));
            assertEquals("Unexpected staging contents: [INVALID_DATABASE]", refusal.getMessage());
            assertTrue(Files.exists(db));
        }
    }

    @Test void refusesDatabaseSymlinkWithoutTouchingItsTarget() throws Exception {
        Path stage = Files.createDirectory(root.resolve("isolated"));
        Path external = Files.writeString(root.resolve("untouched"), "control");
        Path db = stage.resolve("private.mv.db");
        try {
            Files.createSymbolicLink(db, external);
        } catch (UnsupportedOperationException | java.nio.file.FileSystemException unavailable) {
            org.junit.jupiter.api.Assumptions.abort("Symlink creation not available");
        }
        var refusal = assertThrows(H2BackupService.UnexpectedStagingContents.class,
                () -> H2BackupService.requireExactStagingContents(stage, db));
        assertEquals("Unexpected staging contents: [INVALID_DATABASE]", refusal.getMessage());
        assertEquals("control", Files.readString(external));
        assertTrue(Files.isSymbolicLink(db));
    }

    @Test void acceptsAlreadyCurrentSnapshot() throws Exception {
        prepare(snapshot("2",null));
        assertTrue(Files.isRegularFile(root.resolve("ready/openveyra.mv.db")));
    }

    @Test void refusesClaimedV2WithNoPhysicalIndex() throws Exception {
        var key = snapshot("2","DROP INDEX telemetry_tenant_seq");
        assertThrows(SQLException.class,() -> prepare(key));
        assertFalse(Files.exists(root.resolve("ready")));
    }

    @Test void rejectsFutureHistoryEvenIfTelemetryTablesLookValid() throws Exception {
        var key = snapshot("2","UPDATE \"flyway_schema_history\" SET \"version\"='3' WHERE \"version\"='2'");
        assertThrows(SQLException.class,() -> prepare(key));
        assertFalse(Files.exists(root.resolve("ready")));
    }

    @Test void rejectsChangedMigrationAndLeavesNoPrivateScratch() throws Exception {
        var key = snapshot("1","UPDATE \"flyway_schema_history\" SET \"checksum\"=1 WHERE \"version\"='1'");
        assertThrows(org.flywaydb.core.api.FlywayException.class,() -> prepare(key));
        try (var files = Files.list(root)) {
            assertEquals(List.of("original.mv.db","snapshot"),
                    files.map(f->f.getFileName().toString()).sorted().toList());
        }
    }
}
