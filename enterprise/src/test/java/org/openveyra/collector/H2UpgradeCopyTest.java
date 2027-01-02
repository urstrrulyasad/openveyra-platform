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

    @Test void traceObservationDistinguishesFourMigrationBoundariesWithoutReadingPayload() throws Exception {
        Path stage = Files.createDirectory(root.resolve("private-stage"));
        Path db = Files.writeString(stage.resolve("private-db.mv.db"), "synthetic store");
        Path trace = stage.resolve("private-db.trace.db");
        Path liveTemporary = Files.writeString(stage.resolve("private-db.temp.db"), "synthetic temporary");
        for (var point : H2BackupService.MigrationObservation.values()) {
            var phase = H2BackupService.StagingPhase.MIGRATION_VALIDATION;
            H2BackupService.requireNoMigrationTrace(db, phase, point);
            Files.writeString(trace, "synthetic trace not read by observation");
            var refusal = assertThrows(H2BackupService.UnexpectedStagingContents.class,
                    () -> H2BackupService.requireNoMigrationTrace(db, phase, point));
            assertEquals("Unexpected staging contents: [TRACE]; phase=MIGRATION_VALIDATION; observed=" + point,
                    refusal.getMessage());
            assertEquals("synthetic trace not read by observation", Files.readString(trace));
            Files.delete(trace);
            Files.createDirectory(trace);
            assertEquals("Unexpected staging contents: [UNKNOWN]; phase=MIGRATION_VALIDATION; observed=" + point,
                    assertThrows(H2BackupService.UnexpectedStagingContents.class,
                            () -> H2BackupService.requireNoMigrationTrace(db, phase, point)).getMessage());
            Files.delete(trace);
        }
        // Existing closed-stage guard still rejects live-only temporary files.
        assertEquals("Unexpected staging contents: [TEMP]",
                assertThrows(H2BackupService.UnexpectedStagingContents.class,
                        () -> H2BackupService.requireExactStagingContents(stage, db)).getMessage());
        assertTrue(Files.isRegularFile(liveTemporary));
    }

    @Test void transientTraceAfterRealFlywayValidationRefusesEvenWhenKeeperCloseRemovesIt() throws Exception {
        // Production passes the real staging-directory path when constructing
        // the migration JDBC URL. H2 may canonicalize Windows temp paths too.
        Path stage = Files.createDirectory(root.resolve(".openveyra-recovery-fixture")).toRealPath();
        Path base = stage.resolve("synthetic");
        Path db = stage.resolve("synthetic.mv.db");
        Path trace = stage.resolve("synthetic.trace.db");
        var ds = database(base);
        Flyway.configure().dataSource(ds).locations("classpath:db/migration-h2").target("2").load().migrate();
        ds.setURL("jdbc:h2:file:" + stage.resolve("synthetic") + ";IFEXISTS=TRUE;AUTO_SERVER=FALSE;ACCESS_MODE_DATA=r");
        var source = new org.springframework.jdbc.datasource.AbstractDataSource() {
            private boolean keeper = true;
            @Override public java.sql.Connection getConnection() throws SQLException {
                var conn = ds.getConnection();
                if (!keeper) return conn;
                keeper = false;
                // Model a transient sidecar which disappears with keeper closure.
                // Only the fixture deletes it; real migration code never does.
                return (java.sql.Connection) java.lang.reflect.Proxy.newProxyInstance(
                        java.sql.Connection.class.getClassLoader(), new Class<?>[]{java.sql.Connection.class},
                        (proxy, method, args) -> {
                            try {
                                return method.invoke(conn, args);
                            } catch (java.lang.reflect.InvocationTargetException delegated) {
                                throw delegated.getCause();
                            } finally {
                                if ("close".equals(method.getName())) Files.deleteIfExists(trace);
                            }
                        });
            }
            @Override public java.sql.Connection getConnection(String user, String password) throws SQLException {
                return getConnection();
            }
        };
        var refusal = assertThrows(H2BackupService.UnexpectedStagingContents.class,
                () -> H2BackupService.migrationStep(source, stage, db,
                        H2BackupService.StagingPhase.MIGRATION_VALIDATION, flyway -> {
                            flyway.validate();
                            try { Files.writeString(trace, "synthetic trace"); }
                            catch (java.io.IOException unavailable) { throw new java.io.UncheckedIOException(unavailable); }
                            return null;
                        }));
        assertEquals("Unexpected staging contents: [TRACE]; phase=MIGRATION_VALIDATION; observed=FLYWAY_RETURNED",
                refusal.getMessage());
        assertFalse(Files.exists(trace));
        H2StagedLifecycle.requireClosedFile(db);
        H2BackupService.requireExactStagingContents(stage, db);
    }

    @Test void readonlyFinalValidationAndHistoryPreserveExactStoreBytes() throws Exception {
        Path stage = Files.createDirectory(root.resolve(".openveyra-recovery-readonly")).toRealPath();
        Path base = stage.resolve("synthetic");
        Path db = stage.resolve("synthetic.mv.db");
        var source = database(base);
        Flyway.configure().dataSource(source).locations("classpath:db/migration-h2").target("2").load().migrate();
        var ro = database(base);
        ro.setURL("jdbc:h2:file:" + base + ";IFEXISTS=TRUE;AUTO_SERVER=FALSE;ACCESS_MODE_DATA=r");
        try (var c = ro.getConnection()) {
            var jdbc = c.unwrap(org.h2.jdbc.JdbcConnection.class);
            var session = (org.h2.engine.SessionLocal)jdbc.getSession();
            assertTrue(session.getDatabase().getStore().getMvStore().getFileStore().isReadOnly());
        }
        byte[] before = Files.readAllBytes(db);
        H2BackupService.migrationStep(ro, stage, db, H2BackupService.StagingPhase.MIGRATION_VALIDATION,
                flyway -> { flyway.validate(); return null; });
        assertArrayEquals(before, Files.readAllBytes(db));
        var current = H2BackupService.migrationStep(ro, stage, db, H2BackupService.StagingPhase.CURRENT_HISTORY_CHECK,
                flyway -> flyway.info().current());
        assertEquals("2",current.getVersion().getVersion());
        assertEquals(org.flywaydb.core.api.MigrationState.SUCCESS,current.getState());
        assertArrayEquals(before, Files.readAllBytes(db));
        H2StagedLifecycle.requireClosedFile(db);
        H2BackupService.requireExactStagingContents(stage, db);

        new JdbcTemplate(source).execute("UPDATE \"flyway_schema_history\" SET \"checksum\"=1 WHERE \"version\"='1'");
        byte[] corrupted = Files.readAllBytes(db);
        assertThrows(org.flywaydb.core.api.FlywayException.class,
                () -> H2BackupService.migrationStep(ro, stage, db, H2BackupService.StagingPhase.MIGRATION_VALIDATION,
                        flyway -> { flyway.validate(); return null; }));
        assertArrayEquals(corrupted, Files.readAllBytes(db));
        H2StagedLifecycle.requireClosedFile(db);
    }

    @Test void finalPhasesRefuseWritableStoreBeforeFlyway() throws Exception {
        Path stage = Files.createDirectory(root.resolve(".openveyra-recovery-writable-substitution")).toRealPath();
        Path base = stage.resolve("synthetic");
        Path db = stage.resolve("synthetic.mv.db");
        var writable = database(base);
        Flyway.configure().dataSource(writable).locations("classpath:db/migration-h2").target("2").load().migrate();
        for (var phase : List.of(H2BackupService.StagingPhase.MIGRATION_VALIDATION,
                H2BackupService.StagingPhase.CURRENT_HISTORY_CHECK)) {
            var refusal = assertThrows(SQLException.class,
                    () -> H2BackupService.migrationStep(writable, stage, db, phase,
                            flyway -> fail("Writable substitute must never reach Flyway")));
            assertEquals("Expected read-only staged H2 store",refusal.getMessage());
            H2StagedLifecycle.requireClosedFile(db);
            H2BackupService.requireExactStagingContents(stage, db);
        }
    }

    @Test void finalPhasesDoNotReturnAlternateWritableConnectionToFlyway() throws Exception {
        Path stage = Files.createDirectory(root.resolve(".openveyra-recovery-readonly-keeper")).toRealPath();
        Path otherStage = Files.createDirectory(root.resolve(".openveyra-recovery-writable-other")).toRealPath();
        Path base = stage.resolve("synthetic"), other = otherStage.resolve("synthetic");
        Path db = stage.resolve("synthetic.mv.db"), otherDb = otherStage.resolve("synthetic.mv.db");
        for (Path path : List.of(base, other))
            Flyway.configure().dataSource(database(path)).locations("classpath:db/migration-h2").target("2").load().migrate();
        var ro = database(base);
        ro.setURL("jdbc:h2:file:" + base + ";IFEXISTS=TRUE;AUTO_SERVER=FALSE;ACCESS_MODE_DATA=r");
        var alternate = database(other);
        var requested = new java.util.concurrent.atomic.AtomicInteger();
        var source = new org.springframework.jdbc.datasource.AbstractDataSource() {
            @Override public java.sql.Connection getConnection() throws SQLException {
                return requested.incrementAndGet() == 1 ? ro.getConnection() : alternate.getConnection();
            }
            @Override public java.sql.Connection getConnection(String user,String password) throws SQLException {
                return getConnection();
            }
        };
        byte[] before = Files.readAllBytes(db);
        assertThrows(org.flywaydb.core.api.FlywayException.class,
                () -> H2BackupService.migrationStep(source, stage, db, H2BackupService.StagingPhase.MIGRATION_VALIDATION,
                        flyway -> { flyway.validate(); return null; }));
        assertEquals(2, requested.get());
        assertArrayEquals(before, Files.readAllBytes(db));
        H2StagedLifecycle.requireClosedFile(db);
        H2StagedLifecycle.requireClosedFile(otherDb);
        H2BackupService.requireExactStagingContents(stage, db);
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
