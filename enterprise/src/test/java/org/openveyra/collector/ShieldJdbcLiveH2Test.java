package org.openveyra.collector;

import org.junit.jupiter.api.Test;
import org.openveyra.shield.ShieldEngine;
import org.openveyra.shield.ShieldJdbcDriver;
import org.openveyra.shield.ShieldRuntimeGuards;

import java.nio.file.Path;
import java.sql.*;

import static org.junit.jupiter.api.Assertions.*;

/** Real database and proxy tests, not a mocked success response. */
class ShieldJdbcLiveH2Test {
    @Test void guardedJdbcPreservesBindingsAndDoesNotExposeCommonRawDelegatePaths() throws Exception {
        var engine = new ShieldEngine(ShieldEngine.ShieldPolicy.bankingDefault(Path.of(".")));
        try (Connection raw = DriverManager.getConnection("jdbc:h2:mem:shield_bypass_test");
             Connection connection = ShieldJdbcDriver.wrap(raw, new ShieldRuntimeGuards(engine));
             Statement statement = connection.createStatement()) {
            statement.execute("CREATE TABLE sample(id INT PRIMARY KEY, label VARCHAR(64))");
            assertSame(connection, statement.getConnection());
            assertSame(connection, connection.unwrap(Connection.class));
            assertFalse(connection.isWrapperFor(raw.getClass()));
            assertThrows(SQLFeatureNotSupportedException.class, () -> connection.unwrap(raw.getClass()));
            assertSame(connection, connection.getMetaData().getConnection());

            // Bound strings, including apostrophes, are never inspected or logged.
            try (PreparedStatement insert = connection.prepareStatement("INSERT INTO sample VALUES (?, ?)")) {
                insert.setInt(1, 7);
                insert.setString(2, "O'Example");
                assertEquals(1, insert.executeUpdate());
                assertSame(connection, insert.getConnection());
                assertThrows(SQLException.class, () -> insert.executeUpdate("DELETE FROM sample; DROP TABLE sample; --"));
            }
            // A PreparedStatement with a dynamically assembled SQL template
            // is still checked; just using this API is not proof of binding.
            assertThrows(SQLException.class,
                    () -> connection.prepareStatement("SELECT * FROM sample WHERE label = 'x' OR '1'='1' --"));
            try (ResultSet rs = statement.executeQuery("SELECT label FROM sample")) {
                assertSame(statement, rs.getStatement());
                assertTrue(rs.next());
                assertEquals("O'Example", rs.getString(1));
            }
            try (CallableStatement call = connection.prepareCall("CALL ABS(?)")) {
                call.setInt(1, -7);
                assertSame(connection, call.getConnection());
                try (ResultSet rs = call.executeQuery()) {
                    assertTrue(rs.next());
                    assertEquals(7, rs.getInt(1));
                    assertSame(call, rs.getStatement());
                }
            }
        }
    }
}
