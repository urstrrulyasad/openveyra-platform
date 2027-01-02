package org.openveyra.collector;

import org.springframework.jdbc.datasource.AbstractDataSource;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Set;

/**
 * Private, synchronous migration scope. Flyway owns its ordinary JDBC
 * lifecycle; retain each actual acquired connection as a second boundary
 * because dependency cleanup can abort before calling close, even when
 * its operation has otherwise returned.
 */
final class H2MigrationConnections extends AbstractDataSource implements AutoCloseable {
    private final DataSource source;
    private final Set<Connection> opened = Collections.newSetFromMap(new IdentityHashMap<>());
    private boolean closed;

    H2MigrationConnections(DataSource source) {
        this.source = java.util.Objects.requireNonNull(source);
    }

    @Override public synchronized Connection getConnection() throws SQLException {
        if (closed) throw new SQLException("H2 migration connection scope closed");
        return track(source.getConnection());
    }

    @Override public synchronized Connection getConnection(String username, String password) throws SQLException {
        if (closed) throw new SQLException("H2 migration connection scope closed");
        return track(source.getConnection(username, password));
    }

    private Connection track(Connection connection) throws SQLException {
        if (connection == null) throw new SQLException("Missing H2 migration connection");
        opened.add(connection);
        return connection;
    }

    @Override public synchronized void close() throws SQLException {
        if (closed) return;
        closed = true;
        boolean failed = false;
        try {
            for (Connection connection : opened) {
                try {
                    // Do not rely solely on isClosed(): H2 may report a closed
                    // session before the JDBC wrapper unregisters its watcher.
                    connection.close();
                } catch (SQLException | RuntimeException uncertain) {
                    // Try all acquired handles even if one failed. Never expose
                    // driver text or paths in this cleanup diagnostic.
                    failed = true;
                }
            }
        } finally {
            opened.clear();
        }
        if (failed) throw new SQLException("H2 migration connection cleanup failed");
    }
}
