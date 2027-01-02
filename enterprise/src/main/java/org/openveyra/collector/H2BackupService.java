package org.openveyra.collector;

import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.MigrationState;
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

    static String createOnlineBackup(JdbcTemplate jdbc, Path snapshotDir, SecretKey macKey) throws IOException {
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
            return RecoveryManager.createPinnedSnapshot(target, List.of(zip), macKey);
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
        restoreOnlineBackup(snapshotDir, targetDbDir, dbName, macKey, dbUser, dbPassword, null);
    }

    static void restoreOnlineBackup(Path snapshotDir, Path targetDbDir, String dbName, SecretKey macKey,
                                    String dbUser, String dbPassword, String snapshotId) throws IOException, SQLException {
        recover(snapshotDir, targetDbDir, dbName, macKey, dbUser, dbPassword, Action.RESTORE, snapshotId);
    }

    private enum Action { CHECK, RESTORE, UPGRADE_COPY }

    static void upgradeCopy(Path snapshotDir, Path newDbDir, String dbName, SecretKey macKey,
                            String dbUser, String dbPassword) throws IOException, SQLException {
        upgradeCopy(snapshotDir, newDbDir, dbName, macKey, dbUser, dbPassword, null);
    }

    static void upgradeCopy(Path snapshotDir, Path newDbDir, String dbName, SecretKey macKey,
                            String dbUser, String dbPassword, String snapshotId) throws IOException, SQLException {
        recover(snapshotDir, newDbDir, dbName, macKey, dbUser, dbPassword, Action.UPGRADE_COPY, snapshotId);
    }

    /** Exercise the exact authenticated extraction and offline schema check; publish nothing. */
    static void checkOnlineBackup(Path snapshotDir, Path workDir, SecretKey macKey,
                                  String dbUser, String dbPassword) throws IOException, SQLException {
        checkOnlineBackup(snapshotDir, workDir, macKey, dbUser, dbPassword, null);
    }

    static void checkOnlineBackup(Path snapshotDir, Path workDir, SecretKey macKey,
                                  String dbUser, String dbPassword, String snapshotId) throws IOException, SQLException {
        Path root = workDir.toAbsolutePath().normalize();
        if (!Files.isDirectory(root, java.nio.file.LinkOption.NOFOLLOW_LINKS)
                || !root.toRealPath().equals(root.toRealPath(java.nio.file.LinkOption.NOFOLLOW_LINKS))
                || root.toRealPath().startsWith(snapshotDir.toRealPath()))
            throw new SecurityException("Expected existing private scratch directory outside snapshot");
        recover(snapshotDir, root, "openveyra-check", macKey, dbUser, dbPassword, Action.CHECK, snapshotId);
    }

    private static void recover(Path snapshotDir, Path destination, String dbName, SecretKey macKey,
                                String dbUser, String dbPassword, Action action, String snapshotId) throws IOException, SQLException {
        boolean publish = action != Action.CHECK;
        requireKey(macKey);
        if (dbUser == null || !dbUser.matches("[a-zA-Z0-9_.-]{1,64}") || dbPassword == null
                || dbPassword.length() > 4096) throw new SecurityException("Invalid database credentials");
        if (dbName == null || !dbName.matches("[a-zA-Z0-9_-]{1,80}"))
            throw new SecurityException("Invalid database base name");
        Path target = destination.toAbsolutePath().normalize();
        if (publish && (target.getParent() == null || Files.exists(target, java.nio.file.LinkOption.NOFOLLOW_LINKS)))
            throw new SecurityException("Restore destination must be new and offline");
        Path parent = publish ? target.getParent() : target;
        RecoveryManager.requireSeparateRestoreParent(snapshotDir, parent);
        if (action == Action.UPGRADE_COPY && (!Files.isDirectory(parent, java.nio.file.LinkOption.NOFOLLOW_LINKS)
                || !parent.toRealPath().equals(parent.toRealPath(java.nio.file.LinkOption.NOFOLLOW_LINKS))
                || parent.toRealPath().startsWith(snapshotDir.toRealPath())))
            throw new SecurityException("Expected private upgrade parent outside snapshot");
        if (target.toString().contains(";") || parent.toString().startsWith("\\")
                || parent.toString().chars().anyMatch(c -> c < 32))
            throw new SecurityException("Invalid database path");
        Path workspace = RecoveryManager.createPrivateWorkspace(parent);
        Path database = null;
        Throwable primaryFailure = null;
        try {
            Path verified = workspace.resolve("verified");
            // Verify the selection within the same authenticated manifest read used for
            // extraction; a separately authenticated snapshot under this key is not enough.
            if (snapshotId == null) RecoveryManager.restoreAuthenticatedSnapshot(snapshotDir, verified, macKey);
            else RecoveryManager.restorePinnedSnapshot(snapshotDir, verified, macKey, snapshotId);
            try (var files = Files.list(verified)) {
                if (!files.map(p -> p.getFileName().toString()).toList().equals(List.of(BACKUP_ZIP)))
                    throw new SecurityException("Expected exactly one authenticated H2 backup ZIP");
            }
            database = RecoveryManager.createPrivateWorkspace(parent);
            Path real = database.toRealPath();
            if (real.toString().contains(";") || real.toString().startsWith("\\")
                    || real.toString().chars().anyMatch(c -> c < 32))
                throw new SecurityException("Invalid canonical database path");
            Path dbFile = database.resolve(dbName + ".mv.db");
            extractSingleMvStore(verified.resolve(BACKUP_ZIP), dbFile);
            FileVaultStore.restrictOwnerOnly(dbFile);
            requireExactStagingContents(database, dbFile, StagingPhase.EXTRACTION);
            // IFEXISTS prevents a malformed archive from being accepted as a newly created empty database.
            String url = "jdbc:h2:file:" + real.resolve(dbName)
                    + ";IFEXISTS=TRUE;AUTO_SERVER=FALSE;ACCESS_MODE_DATA=r";
            verifyStagedReadOnly(url, dbUser, dbPassword, dbFile, false);
            requireClosedStagingContents(database, dbFile, StagingPhase.INITIAL_SCHEMA_CHECK);
            if (action == Action.UPGRADE_COPY) {
                // Never run DDL against the original DB or the snapshot. H2 DDL can auto-commit;
                // a failed or partial migration must stay inside disposable private staging.
                migrateCopy("jdbc:h2:file:" + real.resolve(dbName) + ";IFEXISTS=TRUE;AUTO_SERVER=FALSE",
                        dbUser, dbPassword, database, dbFile);
                verifyStagedReadOnly(url, dbUser, dbPassword, dbFile, true);
                requireClosedStagingContents(database, dbFile, StagingPhase.FINAL_SCHEMA_CHECK);
            }
            // Check and restore must enforce the same final file boundary as upgrade.
            // Close all database handles before inspecting; never ignore an unexpected sidecar.
            requireClosedStagingContents(database, dbFile, StagingPhase.FINAL_BOUNDARY);
            if (publish) {
                FileVaultStore.restrictOwnerOnly(dbFile);
                RecoveryManager.publishNewDirectory(database, target);
            }
        } catch (IOException | SQLException | RuntimeException | Error failure) {
            primaryFailure = failure;
            throw failure;
        } finally {
            IOException cleanupFailure = null;
            try {
                if (database != null) {
                    Path dbFile = database.resolve(dbName + ".mv.db");
                    // Do not unlink a still-open staged database (possible on
                    // Linux). Leave the private workspace for offline cleanup.
                    if (closureUnconfirmed(primaryFailure)) throw new H2StagedLifecycle.UnconfirmedClosure();
                    if (!Files.notExists(dbFile, java.nio.file.LinkOption.NOFOLLOW_LINKS))
                        H2StagedLifecycle.requireClosedFile(dbFile);
                    deleteWorkspace(database);
                }
            } catch (IOException uncertain) {
                cleanupFailure = uncertain;
            } catch (RuntimeException uncertain) {
                cleanupFailure = new IOException("Private H2 staging cleanup refused");
            } finally {
                try { deleteWorkspace(workspace); }
                catch (IOException uncertain) {
                    if (cleanupFailure == null) cleanupFailure = uncertain;
                    else cleanupFailure.addSuppressed(uncertain);
                }
            }
            if (cleanupFailure != null) {
                if (primaryFailure == null) throw cleanupFailure;
                primaryFailure.addSuppressed(cleanupFailure);
            }
        }
    }

    static boolean closureUnconfirmed(Throwable failure) {
        return failure instanceof H2StagedLifecycle.UnconfirmedClosure || failure != null
                && java.util.Arrays.stream(failure.getSuppressed()).anyMatch(H2StagedLifecycle.UnconfirmedClosure.class::isInstance);
    }

    @FunctionalInterface private interface StagedReadClosure extends AutoCloseable {
        @Override void close() throws IOException, SQLException;
    }

    private static void verifyStagedReadOnly(String url, String user, String password, Path dbFile, boolean verifyIndex)
            throws IOException, SQLException {
        // Resource order matters: close the JDBC connection first, then prove
        // file closure even if schema verification failed. A read-only H2 open
        // can apply a persisted delay without exposing it in SETTINGS.
        H2StagedLifecycle.Identity[] original = {null};
        boolean[] acquired = {false};
        try (StagedReadClosure closure = () -> {
                 if (acquired[0] && original[0] == null) throw new H2StagedLifecycle.UnconfirmedClosure();
                 closeReadOnlyStage(url,user,password,dbFile,original[0]);
             };
             Connection conn = DriverManager.getConnection(url, user, password)) {
            acquired[0] = true;
            original[0] = H2StagedLifecycle.identity(conn,dbFile);
            verifyOpenVeyraSchema(conn);
            if (verifyIndex) verifySampleIndex(conn);
        }
    }

    private static void closeReadOnlyStage(String url, String user, String password, Path dbFile, H2StagedLifecycle.Identity original)
            throws IOException, SQLException {
        try {
            H2StagedLifecycle.requireClosedFile(dbFile);
        } catch (H2StagedLifecycle.RetainedLocalLock retained) {
            // Only an overlapping lock in this JVM on this fresh private file
            // permits trying the same embedded, authenticated staged database.
            // Another process's lock or any other uncertainty remains refusal.
            try (Connection conn = DriverManager.getConnection(url,user,password);
                 var lifecycle = H2StagedLifecycle.retainedReadOnly(conn,dbFile,original)) {
                // Normal authorized SHUTDOWN on close; no data writes or settings changes.
            } catch (SQLException | IOException | RuntimeException uncertain) {
                // A failed reopen/shutdown never authorizes deletion even if
                // an OS lock probe could subsequently give a misleading result.
                var failure = new H2StagedLifecycle.UnconfirmedClosure();
                failure.addSuppressed(uncertain);
                throw failure;
            }
        }
        if (original != null) original.requireClosed(dbFile);
        else H2StagedLifecycle.requireClosedFile(dbFile);
    }

    private static void requireClosedStagingContents(Path database, Path dbFile, StagingPhase phase)
            throws IOException, SQLException {
        requireExactStagingContents(database, dbFile, phase);
        H2StagedLifecycle.requireClosedFile(dbFile);
        requireExactStagingContents(database, dbFile, phase);
    }

    private enum StagingIssue { MISSING_DATABASE, INVALID_DATABASE, TRACE, TEMP, LOCK, UNKNOWN }

    enum StagingPhase { EXTRACTION, INITIAL_SCHEMA_CHECK, HISTORY_CHECK, MIGRATION, MIGRATION_VALIDATION,
        CURRENT_HISTORY_CHECK, FINAL_SCHEMA_CHECK, FINAL_BOUNDARY }

    // These are observation points, never attribution to a writer or diagnosis
    // of the trace contents. A trace can originate from an unrelated H2 watcher.
    enum MigrationObservation { KEEPER_OPENED, FLYWAY_RETURNED, SCOPE_CLOSED, KEEPER_CLOSED }

    /** Fixed-category and fixed-phase diagnostics only. Never include names, URLs or trace contents. */
    static final class UnexpectedStagingContents extends SQLException {
        private UnexpectedStagingContents(java.util.EnumSet<StagingIssue> issues, StagingPhase phase) {
            this(issues, phase, null);
        }

        private UnexpectedStagingContents(java.util.EnumSet<StagingIssue> issues, StagingPhase phase,
                                          MigrationObservation observation) {
            super("Unexpected staging contents: " + issues + (phase == null ? "" : "; phase=" + phase)
                    + (observation == null ? "" : "; observed=" + observation));
        }
    }

    /** During migration, inspect only the expected trace path, not live temporary files. */
    static void requireNoMigrationTrace(Path dbFile, StagingPhase phase, MigrationObservation observation)
            throws IOException, SQLException {
        Path trace = dbFile.resolveSibling(dbFile.getFileName().toString().replaceFirst("\\.mv\\.db$", "") + ".trace.db");
        java.nio.file.attribute.BasicFileAttributes attrs;
        try {
            attrs = Files.readAttributes(trace, java.nio.file.attribute.BasicFileAttributes.class,
                    java.nio.file.LinkOption.NOFOLLOW_LINKS);
        } catch (java.nio.file.NoSuchFileException absent) {
            // Absence is the only normal result. An indeterminate observation
            // is not success. Keep underlying file names out of diagnostics.
            return;
        } catch (IOException unavailable) {
            throw new IOException("Staged H2 trace observation unavailable; phase=" + phase + "; observed=" + observation);
        }
        var issue = attrs.isRegularFile() ? StagingIssue.TRACE : StagingIssue.UNKNOWN;
        // Even a trace that might disappear before the final closed-file
        // boundary is grounds to refuse publication. Resources still close.
        throw new UnexpectedStagingContents(java.util.EnumSet.of(issue), phase, observation);
    }

    static void requireExactStagingContents(Path database, Path dbFile) throws IOException, SQLException {
        requireExactStagingContents(database, dbFile, null);
    }

    static void requireExactStagingContents(Path database, Path dbFile, StagingPhase phase) throws IOException, SQLException {
        if (!Files.isDirectory(database, java.nio.file.LinkOption.NOFOLLOW_LINKS))
            throw new UnexpectedStagingContents(java.util.EnumSet.of(StagingIssue.INVALID_DATABASE), phase);
        try (var files = Files.list(database)) {
            var entries = files.toList();
            var issues = java.util.EnumSet.noneOf(StagingIssue.class);
            if (!entries.contains(dbFile)) {
                issues.add(StagingIssue.MISSING_DATABASE);
            } else {
                var attributes = Files.readAttributes(dbFile, java.nio.file.attribute.BasicFileAttributes.class,
                        java.nio.file.LinkOption.NOFOLLOW_LINKS);
                if (!attributes.isRegularFile() || attributes.size() == 0)
                    issues.add(StagingIssue.INVALID_DATABASE);
            }
            String dbName = dbFile.getFileName().toString().replaceFirst("\\.mv\\.db$", "");
            for (Path entry : entries) {
                if (entry.equals(dbFile)) continue;
                String name = entry.getFileName().toString();
                if (!Files.isRegularFile(entry, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                    issues.add(StagingIssue.UNKNOWN);
                } else if (name.equals(dbName + ".trace.db")) {
                    issues.add(StagingIssue.TRACE);
                } else if (name.equals(dbName + ".lock.db")) {
                    issues.add(StagingIssue.LOCK);
                } else if (name.equals(dbName + ".temp.db") || name.equals(dbName + ".mv.db.tempFile")
                        || name.equals(dbName + ".mv.db.newFile")
                        || (name.startsWith(dbName + ".") && name.endsWith(".temp.db"))) {
                    issues.add(StagingIssue.TEMP);
                } else {
                    issues.add(StagingIssue.UNKNOWN);
                }
            }
            if (!issues.isEmpty()) throw new UnexpectedStagingContents(issues, phase);
        }
    }

    private static void migrateCopy(String url, String user, String password, Path database, Path dbFile)
            throws IOException, SQLException {
        var source = new org.h2.jdbcx.JdbcDataSource();
        source.setURL(url);
        source.setUser(user);
        source.setPassword(password);
        var history = migrationStep(source, database, dbFile, StagingPhase.HISTORY_CHECK, flyway -> flyway.info().applied());
        if (history.length < 1 || history.length > 2) throw new SQLException("Unsupported history");
        for (int i = 0; i < history.length; i++) {
            var row = history[i];
            if (row.getState() != MigrationState.SUCCESS || row.getVersion() == null
                    || !Integer.toString(i + 1).equals(row.getVersion().getVersion())
                    || row.getChecksum() == null) throw new SQLException("Unexpected migration");
        }
        var migrated = migrationStepWithDelay(source, database, dbFile, StagingPhase.MIGRATION, false, Flyway::migrate);
        // These steps must not migrate or modify the copied store. Use H2's
        // physical read-only access to avoid normal close-time write/compact
        // work. The observed delay on the same writable copy is still subject
        // to the existing authorized SHUTDOWN and closure proof.
        var readOnly = new org.h2.jdbcx.JdbcDataSource();
        readOnly.setURL(url + ";ACCESS_MODE_DATA=r");
        readOnly.setUser(user);
        readOnly.setPassword(password);
        migrationStepWithDelay(readOnly, database, dbFile, StagingPhase.MIGRATION_VALIDATION,
                migrated.requiresShutdown(), flyway -> { flyway.validate(); return null; });
        var current = migrationStepWithDelay(readOnly, database, dbFile, StagingPhase.CURRENT_HISTORY_CHECK,
                migrated.requiresShutdown(), flyway -> flyway.info().current()).value();
        if (current == null || current.getState() != MigrationState.SUCCESS || current.getVersion() == null
                || !"2".equals(current.getVersion().getVersion())) throw new SQLException("Incomplete migration");
    }

    // Package-local for deterministic fixtures using the exact migration boundary.
    static <T> T migrationStep(javax.sql.DataSource source, Path database, Path dbFile, StagingPhase phase,
                                       java.util.function.Function<Flyway,T> step) throws IOException, SQLException {
        return migrationStepWithDelay(source,database,dbFile,phase,false,step).value();
    }

    private record MigrationResult<T>(T value, boolean requiresShutdown) {}

    private static <T> MigrationResult<T> migrationStepWithDelay(javax.sql.DataSource source, Path database,
            Path dbFile, StagingPhase phase, boolean knownDelayed,
            java.util.function.Function<Flyway,T> step) throws IOException, SQLException {
        // Flyway closes its own handles. Retain a dedicated staging connection
        // solely until that scope ends, then normal SHUTDOWN through the same
        // authorized, isolated database. No staged handle survives the step.
        H2StagedLifecycle.Identity[] original = {null};
        boolean[] acquired = {false};
        T result;
        boolean delayed;
        boolean readOnly = phase == StagingPhase.MIGRATION_VALIDATION || phase == StagingPhase.CURRENT_HISTORY_CHECK;
        try (StagedReadClosure proof = () -> {
                 if (original[0] != null) original[0].requireClosed(dbFile);
                 else if (acquired[0]) throw new H2StagedLifecycle.UnconfirmedClosure();
                 else H2StagedLifecycle.requireClosedFile(dbFile);
             };
             Connection keeper = source.getConnection()) {
            acquired[0] = true;
            try (var lifecycle = new H2StagedLifecycle(keeper, dbFile, knownDelayed)) {
                original[0] = lifecycle.identity();
                delayed = lifecycle.requiresShutdown();
                requireNoMigrationTrace(dbFile, phase, MigrationObservation.KEEPER_OPENED);
                var identity = lifecycle.identity();
                if (readOnly) identity.requireReadOnly();
                result = migrationStep(source, dbFile, phase, step,
                        readOnly ? connection -> identity.requireSameReadOnlyConnection(connection, dbFile)
                                : connection -> {});
                requireNoMigrationTrace(dbFile, phase, MigrationObservation.SCOPE_CLOSED);
            }
        }
        requireNoMigrationTrace(dbFile, phase, MigrationObservation.KEEPER_CLOSED);
        requireClosedStagingContents(database, dbFile, phase);
        return new MigrationResult<>(result, delayed);
    }

    private static <T> T migrationStep(javax.sql.DataSource source, Path dbFile, StagingPhase phase,
                                       java.util.function.Function<Flyway,T> step, H2MigrationConnections.ConnectionCheck check)
            throws IOException, SQLException {
        try (var scope = new H2MigrationConnections(source, check)) {
            Flyway flyway = Flyway.configure().dataSource(scope)
                    .locations("classpath:db/migration-h2").target("2").loggers(new String[0])
                    .ignoreMigrationPatterns(new String[0]).baselineOnMigrate(false).cleanDisabled(true)
                    .skipDefaultCallbacks(true).validateOnMigrate(true).load();
            T result = step.apply(flyway);
            requireNoMigrationTrace(dbFile, phase, MigrationObservation.FLYWAY_RETURNED);
            return result;
        }
    }

    private static void verifySampleIndex(Connection connection) throws SQLException {
        var indexed = new java.util.TreeMap<Integer,String>();
        try (var rows = connection.getMetaData().getIndexInfo(null,"PUBLIC","TELEMETRY_SAMPLE",false,false)) {
            while (rows.next()) {
                if ("TELEMETRY_TENANT_SEQ".equals(rows.getString("INDEX_NAME")))
                    indexed.put(rows.getInt("ORDINAL_POSITION"), rows.getString("COLUMN_NAME"));
            }
        }
        if (!indexed.equals(Map.of(1,"TENANT_ID",2,"SEQ"))) throw new SQLException("Incorrect sample index");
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
        requireTable(connection, "TELEMETRY_SAMPLE",
                java.util.Set.of("SEQ", "TENANT_ID", "INSTANCE_ID", "RECEIVED_MS", "PAYLOAD"));
        requireTable(connection, "TELEMETRY_AUDIT",
                java.util.Set.of("SEQ", "TENANT_ID", "OCCURRED_MS", "ROLE_NAME", "ACTION", "INSTANCE_ID"));
    }

    private static void requireTable(Connection connection, String table, java.util.Set<String> required)
            throws SQLException {
        // Metadata checks do not evaluate expressions or views in the restored database.
        var metadata = connection.getMetaData();
        String pattern = table.replace("_", metadata.getSearchStringEscape() + "_");
        try (var tables = metadata.getTables(null, "PUBLIC", pattern, new String[]{"BASE TABLE"})) {
            if (!tables.next() || !table.equals(tables.getString("TABLE_NAME"))
                    || !"PUBLIC".equals(tables.getString("TABLE_SCHEM")) || tables.next())
                throw new SQLException("Expected OpenVeyra base table");
        }
        var columns = new java.util.HashSet<String>();
        try (var rows = metadata.getColumns(null, "PUBLIC", pattern, null)) {
            while (rows.next()) {
                if (table.equals(rows.getString("TABLE_NAME")) && "PUBLIC".equals(rows.getString("TABLE_SCHEM")))
                    columns.add(rows.getString("COLUMN_NAME"));
            }
        }
        if (!columns.containsAll(required)) throw new SQLException("OpenVeyra schema incomplete");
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
