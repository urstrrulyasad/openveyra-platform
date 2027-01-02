package org.openveyra.collector;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.sql.Connection;
import java.sql.SQLException;

/** Lifecycle checks only for the exclusively owned, authenticated, disposable recovery copy. */
final class H2StagedLifecycle implements AutoCloseable {
    private final Connection connection;
    private final boolean delayed;
    private final Identity identity;

    // H2 is pinned. This is an identity/closure observation through the actual
    // embedded JDBC session, never an internal setter or authorization bypass.
    static final class Identity {
        private final org.h2.engine.Database database;
        private Identity(org.h2.engine.Database database) { this.database = database; }

        void requireReadOnly() throws SQLException {
            // The URL is a request, not proof that H2 actually opened the
            // expected embedded store read-only (e.g. a reused engine).
            var fileStore = database.getStore().getMvStore().getFileStore();
            if (!database.isReadOnly() || fileStore == null || !fileStore.isReadOnly())
                throw new SQLException("Expected read-only staged H2 store");
        }

        void requireSameReadOnlyConnection(Connection conn, Path dbFile) throws IOException, SQLException {
            Identity candidate = identity(conn, dbFile);
            if (candidate.database != database)
                throw new SQLException("Staged H2 validation identity not confirmed");
            candidate.requireReadOnly();
        }

        void requireClosed(Path dbFile) throws IOException {
            requireClosedFile(dbFile);
            if (!database.isClosing()) throw new UnconfirmedClosure();
            // H2's isClosed() may wait for an in-progress close/store lock. Do
            // not add an unbounded wait to the publication gate. A timed-out
            // observer never authorizes publication or removal; it is daemon-only.
            var proof = new java.util.concurrent.FutureTask<Boolean>(() -> database.getStore().getMvStore().isClosed());
            var observer = new Thread(proof,"openveyra-staged-h2-close-proof");
            observer.setDaemon(true);
            observer.start();
            try {
                if (!proof.get(2,java.util.concurrent.TimeUnit.SECONDS)) throw new UnconfirmedClosure();
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new UnconfirmedClosure();
            } catch (java.util.concurrent.ExecutionException | java.util.concurrent.TimeoutException uncertain) {
                throw new UnconfirmedClosure();
            } finally { proof.cancel(true); }
            requireClosedFile(dbFile);
        }
    }

    H2StagedLifecycle(Connection connection, Path dbFile) throws SQLException, IOException {
        this(connection,dbFile,null,false);
    }

    // Read-only phases may not expose the persisted delay in SETTINGS. The
    // caller may carry the positive observation from the preceding writable
    // migration on this same isolated copy, without changing the setting.
    H2StagedLifecycle(Connection connection, Path dbFile, boolean knownDelayed) throws SQLException, IOException {
        this(connection,dbFile,null,knownDelayed);
    }

    private H2StagedLifecycle(Connection connection, Path dbFile, Identity retainedLocal, boolean knownDelayed) throws SQLException, IOException {
        this.connection = connection;
        this.identity = identity(connection,dbFile);
        if (retainedLocal != null && identity.database != retainedLocal.database)
            throw new SQLException("Retained staged H2 identity not confirmed");
        delayed = retainedLocal != null || knownDelayed || nonzeroDelay(connection);
    }

    static Identity identity(Connection connection, Path dbFile) throws SQLException, IOException {
        // Only accept an embedded JDBC connection to the exact canonical file in
        // this fresh private staging workspace. No external DB or backup source.
        String url = connection.getMetaData().getURL();
        String prefix = "jdbc:h2:file:";
        if (dbFile.getParent() == null || !dbFile.getParent().getFileName().toString().startsWith(".openveyra-recovery-")
                || !Files.isRegularFile(dbFile, LinkOption.NOFOLLOW_LINKS)
                || !dbFile.toRealPath().equals(dbFile.toRealPath(LinkOption.NOFOLLOW_LINKS))
                || url == null || !url.startsWith(prefix))
            throw new SQLException("Expected private staged H2 database");
        Path canonical = dbFile.toRealPath();
        Path base = canonical.resolveSibling(canonical.getFileName().toString().replaceFirst("\\.mv\\.db$", ""));
        String name = url.substring(prefix.length());
        int options = name.indexOf(';');
        if (options >= 0) name = name.substring(0, options);
        if (!Path.of(name).toAbsolutePath().normalize().equals(base))
            throw new SQLException("Staged H2 database identity not confirmed");
        var jdbc = connection.unwrap(org.h2.jdbc.JdbcConnection.class);
        if (!(jdbc.getSession() instanceof org.h2.engine.SessionLocal embedded))
            throw new SQLException("Expected embedded staged H2 session");
        return new Identity(embedded.getDatabase());
    }

    Identity identity() { return identity; }
    boolean requiresShutdown() { return delayed; }

    // Read-only H2 startup can apply a persisted delay without exposing it in
    // SETTINGS. Require both a retained same-JVM lock and actual original DB identity.
    static H2StagedLifecycle retainedReadOnly(Connection connection, Path dbFile, Identity original) throws SQLException, IOException {
        if (original == null) throw new SQLException("Missing original staged H2 identity");
        return new H2StagedLifecycle(connection,dbFile,original,true);
    }

    private static boolean nonzeroDelay(Connection connection) throws SQLException {
        // H2 exposes persisted settings here. Missing DB_CLOSE_DELAY is the
        // engine default zero. Never SET this setting: that changes the DB.
        try (var statement = connection.createStatement();
             var rows = statement.executeQuery("SELECT SETTING_VALUE FROM INFORMATION_SCHEMA.SETTINGS WHERE SETTING_NAME='DB_CLOSE_DELAY'")) {
            if (!rows.next()) return false;
            String value = rows.getString(1);
            if (value == null || !value.matches("-1|0|[1-9][0-9]{0,9}") || rows.next())
                throw new SQLException("Unsupported staged H2 close delay");
            try { return Integer.parseInt(value) != 0; }
            catch (NumberFormatException invalid) { throw new SQLException("Unsupported staged H2 close delay"); }
        }
    }

    @Override public void close() throws SQLException {
        if (!delayed) return;
        // Normal SHUTDOWN is a documented H2 command that requires the
        // supplied user's existing admin right, closes the database and does
        // not persist a new close-delay setting. Never grant a right, use an
        // internal setter, kill a session or shut down an unrelated database.
        try (var statement = connection.createStatement()) {
            try (var rows = statement.executeQuery("SELECT IS_ADMIN FROM INFORMATION_SCHEMA.USERS WHERE USER_NAME=CURRENT_USER")) {
                if (!rows.next() || !rows.getBoolean(1) || rows.next())
                    throw new SQLException("Delayed staged H2 recovery requires existing shutdown authorization");
            }
            try (var rows = statement.executeQuery("SELECT COUNT(*) FROM INFORMATION_SCHEMA.SESSIONS")) {
                if (!rows.next() || rows.getLong(1) != 1 || rows.next())
                    throw new SQLException("Expected exactly one private staged H2 session");
            }
            statement.execute("SHUTDOWN");
        }
    }

    /** The pinned local file-based H2 backend holds an OS file lock while open. */
    static class UnconfirmedClosure extends IOException {
        UnconfirmedClosure() { super("Staged H2 closure not confirmed"); }
    }

    static final class RetainedLocalLock extends UnconfirmedClosure {}

    static void requireClosedFile(Path dbFile) throws IOException {
        if (!Files.isRegularFile(dbFile, LinkOption.NOFOLLOW_LINKS)) throw new UnconfirmedClosure();
        // No writes; take and release a nonblocking exclusive file lock. This
        // catches an H2 store retained even when every JDBC handle says closed.
        try (var channel = FileChannel.open(dbFile, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
             var lock = channel.tryLock()) {
            if (lock == null) throw new UnconfirmedClosure();
        } catch (OverlappingFileLockException local) {
            throw new RetainedLocalLock();
        } catch (IOException | RuntimeException denied) {
            throw new UnconfirmedClosure();
        }
    }
}
