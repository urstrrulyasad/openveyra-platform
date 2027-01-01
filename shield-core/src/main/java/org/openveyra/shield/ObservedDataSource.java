package org.openveyra.shield;

import java.io.PrintWriter;
import java.sql.Connection;
import java.sql.ConnectionBuilder;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.ShardingKeyBuilder;
import java.util.Objects;
import java.util.logging.Logger;
import javax.sql.DataSource;

/** Time pool acquisition, not connection lifetime or SQL. Pool ownership stays with the caller. */
public final class ObservedDataSource implements DataSource {
    private final DataSource pool;

    private ObservedDataSource(DataSource pool) { this.pool = pool; }

    public static DataSource wrap(DataSource pool) {
        Objects.requireNonNull(pool);
        return pool instanceof ObservedDataSource || !RuntimeObservation.enabled()
                ? pool : new ObservedDataSource(pool);
    }

    @Override public Connection getConnection() throws SQLException {
        return acquire(null, null, false);
    }
    @Override public Connection getConnection(String user, String password) throws SQLException {
        return acquire(user, password, true);
    }
    private Connection acquire(String user, String password, boolean supplied) throws SQLException {
        long start = RuntimeObservation.start();
        boolean failed = true;
        try {
            Connection connection = supplied ? pool.getConnection(user, password) : pool.getConnection();
            failed = connection == null;
            return connection;
        } finally {
            RuntimeObservation.finish(RuntimeObservation.Kind.POOL, start, failed);
        }
    }

    @Override public PrintWriter getLogWriter() throws SQLException { return pool.getLogWriter(); }
    @Override public void setLogWriter(PrintWriter out) throws SQLException { pool.setLogWriter(out); }
    @Override public int getLoginTimeout() throws SQLException { return pool.getLoginTimeout(); }
    @Override public void setLoginTimeout(int seconds) throws SQLException { pool.setLoginTimeout(seconds); }
    @Override public Logger getParentLogger() throws SQLFeatureNotSupportedException { return pool.getParentLogger(); }
    @Override public ConnectionBuilder createConnectionBuilder() throws SQLException { return pool.createConnectionBuilder(); }
    @Override public ShardingKeyBuilder createShardingKeyBuilder() throws SQLException { return pool.createShardingKeyBuilder(); }
    @Override public boolean isWrapperFor(Class<?> type) throws SQLException {
        return type.isInstance(this) || pool.isWrapperFor(type);
    }
    @Override public <T> T unwrap(Class<T> type) throws SQLException {
        return type.isInstance(this) ? type.cast(this) : pool.unwrap(type);
    }
}
