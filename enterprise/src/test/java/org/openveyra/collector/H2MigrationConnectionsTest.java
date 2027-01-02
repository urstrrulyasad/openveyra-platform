package org.openveyra.collector;

import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.datasource.AbstractDataSource;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayDeque;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class H2MigrationConnectionsTest {
    @Test void closesActualConnectionsEvenWhenMigrationBodyFails() throws Exception {
        var source = new JdbcDataSource();
        source.setURL("jdbc:h2:mem:scope-" + java.util.UUID.randomUUID());
        source.setUser("sa");
        var handles = new java.util.ArrayList<Connection>();
        var scope = new H2MigrationConnections(source);
        assertThrows(IllegalStateException.class, () -> {
            try (scope) {
                handles.add(scope.getConnection());
                handles.add(scope.getConnection("sa", ""));
                for (var connection : handles) {
                    assertFalse(connection.isClosed());
                    try (var stmt = connection.createStatement()) {
                        assertTrue(stmt.execute("SELECT 1"));
                    }
                }
                throw new IllegalStateException("Synthetic migration failure");
            }
        });
        assertEquals(2, handles.size());
        for (var connection : handles) assertTrue(connection.isClosed());
        assertThrows(SQLException.class, scope::getConnection);
        assertThrows(SQLException.class, () -> scope.getConnection("sa", ""));
    }

    private static final class Handle {
        final Connection connection;
        int attempts;
        Handle(boolean fail) {
            connection = (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),
                    new Class<?>[]{Connection.class}, (obj, method, args) -> switch (method.getName()) {
                        case "isClosed" -> true;
                        case "close" -> {
                            attempts++;
                            if (fail) throw new SQLException("Private fixture text");
                            yield null;
                        }
                        default -> throw new AssertionError("Unexpected method: " + method.getName());
                    });
        }
    }

    @Test void attemptsEveryCloseEvenForAnAlreadyClosedSessionAndRefusesCleanupFailure() throws Exception {
        var good = new Handle(false);
        var bad = new Handle(true);
        var queue = new ArrayDeque<>(List.of(good.connection,bad.connection,good.connection));
        var source = new AbstractDataSource() {
            @Override public Connection getConnection() { return queue.remove(); }
            @Override public Connection getConnection(String user, String password) { return queue.remove(); }
        };
        var scope = new H2MigrationConnections(source);
        assertSame(good.connection, scope.getConnection());
        assertSame(bad.connection, scope.getConnection("fixture", "fixture"));
        assertSame(good.connection, scope.getConnection());
        assertTrue(good.connection.isClosed());
        var failure = assertThrows(SQLException.class, scope::close);
        assertEquals("H2 migration connection cleanup failed", failure.getMessage());
        assertEquals(1, good.attempts);
        assertEquals(1, bad.attempts);
        assertThrows(SQLException.class, scope::getConnection);
    }

    @Test void refusedValidationHandleIsClosedAndCannotBeRetried() throws Exception {
        var good = new Handle(false);
        var refused = new Handle(false);
        var queue = new ArrayDeque<>(List.of(good.connection, refused.connection));
        var source = new AbstractDataSource() {
            @Override public Connection getConnection() { return queue.remove(); }
            @Override public Connection getConnection(String user,String password) { return queue.remove(); }
        };
        var scope = new H2MigrationConnections(source, conn -> {
            if (conn == refused.connection) throw new SQLException("Fixture read-only validation refused");
        });
        assertSame(good.connection, scope.getConnection());
        assertThrows(SQLException.class, () -> scope.getConnection("fixture","fixture"));
        assertThrows(SQLException.class, scope::getConnection);
        assertEquals("H2 migration connection validation failed", assertThrows(SQLException.class, scope::close).getMessage());
        assertEquals(1, good.attempts);
        assertEquals(1, refused.attempts);
    }

    @Test void migrationFailureRemainsPrimaryEvenIfScopeCleanupFails() {
        var bad = new Handle(true);
        var source = new AbstractDataSource() {
            @Override public Connection getConnection() { return bad.connection; }
            @Override public Connection getConnection(String user, String password) { return bad.connection; }
        };
        var failure = assertThrows(IllegalStateException.class, () -> {
            try (var scope = new H2MigrationConnections(source)) {
                scope.getConnection();
                throw new IllegalStateException("Synthetic Flyway failure");
            }
        });
        assertEquals("Synthetic Flyway failure", failure.getMessage());
        assertEquals(1, failure.getSuppressed().length);
        assertEquals("H2 migration connection cleanup failed", failure.getSuppressed()[0].getMessage());
        assertEquals(1, bad.attempts);
    }

}
