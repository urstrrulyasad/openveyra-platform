package org.openveyra.shield;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.CallableStatement;
import java.sql.DatabaseMetaData;
import java.sql.ResultSet;
import java.sql.Driver;
import java.sql.DriverManager;
import java.sql.DriverPropertyInfo;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.Statement;
import java.util.Properties;
import java.util.Set;
import java.util.ArrayDeque;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Logger;

/**
 * Real JDBC runtime enforcement proxy driver ({@code jdbc:openveyra:<real-jdbc-url>}).
 * Wraps JDBC Connections and Statements via dynamic proxies so SQL statements are inspected
 * by {@link ShieldRuntimeGuards} BEFORE reaching the underlying database driver.
 * Zero LLM calls in the synchronous query path.
 */
public final class ShieldJdbcDriver implements Driver {
    public static final String URL_PREFIX = "jdbc:openveyra:";

    private static final Set<String> EXEC_METHODS = Set.of(
            "execute", "executeQuery", "executeUpdate", "executeLargeUpdate", "addBatch"
    );
    private static final AtomicReference<ShieldRuntimeGuards> DEFAULT_GUARDS = new AtomicReference<>();
    private static final ArrayDeque<ShieldEngine.ShieldEvent> EVENT_LOG = new ArrayDeque<>();
    private static final int MAX_LOGGED_EVENTS = 500;

    static {
        try {
            DriverManager.registerDriver(new ShieldJdbcDriver());
        } catch (SQLException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    public static void configureDefaultGuards(ShieldRuntimeGuards guards) {
        DEFAULT_GUARDS.set(guards);
    }

    public static ShieldRuntimeGuards defaultGuards() {
        return DEFAULT_GUARDS.get();
    }

    public static synchronized java.util.List<ShieldEngine.ShieldEvent> recentEvents() {
        return java.util.List.copyOf(EVENT_LOG);
    }

    public static synchronized void clearEvents() {
        EVENT_LOG.clear();
    }

    /** Wraps an already-opened JDBC Connection with synchronous Shield SQL enforcement. */
    public static Connection wrap(Connection delegate, ShieldRuntimeGuards guards) {
        if (delegate == null || guards == null) {
            throw new IllegalArgumentException("Delegate connection and ShieldRuntimeGuards are required");
        }
        InvocationHandler handler = (proxy, method, args) -> {
            String name = method.getName();
            if (guards.protectMode() && wrapperMethod(name)) return restrictedWrapper(proxy, name, args);
            if (("prepareStatement".equals(name) || "prepareCall".equals(name))
                    && args != null && args.length > 0 && args[0] instanceof String sql) {
                checkSql(guards, sql, true);
                Object stmt = invoke(delegate, method, args);
                return stmt instanceof Statement st ? wrapStatement(st, guards, (Connection) proxy) : stmt;
            }
            Object res = invoke(delegate, method, args);
            if ("createStatement".equals(name) && res instanceof Statement st) {
                return wrapStatement(st, guards, (Connection) proxy);
            }
            if (guards.protectMode() && res instanceof DatabaseMetaData metadata) {
                return wrapMetadata(metadata, guards, (Connection) proxy);
            }
            return res;
        };
        return (Connection) Proxy.newProxyInstance(
                ShieldJdbcDriver.class.getClassLoader(),
                new Class<?>[]{Connection.class},
                handler
        );
    }

    private static void checkSql(ShieldRuntimeGuards guards, String sql, boolean parameterized) throws SQLException {
        ShieldRuntimeGuards.GuardDecision<Void> decision = guards.guardJdbcQuery(sql, parameterized, () -> null);
        recordEvent(decision.event());
        if (!decision.executed()) {
            throw new SQLException("OpenVeyra Shield blocked SQL operation: " + decision.event().reason(), "42000");
        }
    }

    private static boolean wrapperMethod(String method) {
        return "unwrap".equals(method) || "isWrapperFor".equals(method);
    }

    private static Object restrictedWrapper(Object proxy, String name, Object[] args) throws SQLException {
        boolean compatible = args != null && args.length == 1 && args[0] instanceof Class<?> type
                && type.isInstance(proxy);
        if ("isWrapperFor".equals(name)) return compatible;
        if (compatible) return proxy;
        throw new SQLFeatureNotSupportedException("Raw JDBC delegate unwrapping is unavailable in Shield protect mode");
    }

    private static Statement wrapStatement(Statement delegate, ShieldRuntimeGuards guards, Connection connection) {
        // CallableStatement extends PreparedStatement extends Statement.
        // Preserve the declared JDBC return type while guarding all inherited
        // SQL-taking execute/addBatch variants, even on prepared statements.
        Class<?> api = delegate instanceof CallableStatement ? CallableStatement.class
                : delegate instanceof PreparedStatement ? PreparedStatement.class : Statement.class;
        InvocationHandler handler = (proxy, method, args) -> {
            String name = method.getName();
            if ("getConnection".equals(name)) return connection;
            if (guards.protectMode() && wrapperMethod(name)) return restrictedWrapper(proxy, name, args);
            if (EXEC_METHODS.contains(name)
                    && args != null && args.length > 0 && args[0] instanceof String sql) {
                checkSql(guards, sql, false);
            }
            Object result;
            // Record only actual execution, not prepare/addBatch or rejected SQL.
            if (name.startsWith("execute") && (EXEC_METHODS.contains(name)
                    || "executeBatch".equals(name) || "executeLargeBatch".equals(name))) {
                long start = RuntimeObservation.start();
                boolean failed = true;
                try {
                    result = invoke(delegate, method, args);
                    failed = false;
                } finally {
                    RuntimeObservation.finish(RuntimeObservation.Kind.JDBC, start, failed);
                }
            } else {
                result = invoke(delegate, method, args);
            }
            if (guards.protectMode() && result instanceof ResultSet rs) {
                return wrapResultSet(rs, (Statement) proxy);
            }
            return result;
        };
        return (Statement) Proxy.newProxyInstance(
                ShieldJdbcDriver.class.getClassLoader(), new Class<?>[]{api}, handler);
    }

    private static ResultSet wrapResultSet(ResultSet delegate, Statement statement) {
        return (ResultSet) Proxy.newProxyInstance(ShieldJdbcDriver.class.getClassLoader(),
                new Class<?>[]{ResultSet.class}, (proxy, method, args) -> {
                    if ("getStatement".equals(method.getName())) return statement;
                    if (wrapperMethod(method.getName())) return restrictedWrapper(proxy, method.getName(), args);
                    return invoke(delegate, method, args);
                });
    }

    private static DatabaseMetaData wrapMetadata(DatabaseMetaData delegate, ShieldRuntimeGuards guards, Connection connection) {
        return (DatabaseMetaData) Proxy.newProxyInstance(ShieldJdbcDriver.class.getClassLoader(),
                new Class<?>[]{DatabaseMetaData.class}, (proxy, method, args) -> {
                    if ("getConnection".equals(method.getName())) return connection;
                    if (wrapperMethod(method.getName())) return restrictedWrapper(proxy, method.getName(), args);
                    Object result = invoke(delegate, method, args);
                    return guards.protectMode() && result instanceof ResultSet rs ? wrapResultSet(rs, null) : result;
                });
    }

    private static Object invoke(Object target, Method method, Object[] args) throws Throwable {
        try {
            return method.invoke(target, args);
        } catch (InvocationTargetException e) {
            throw e.getCause();
        }
    }

    private static synchronized void recordEvent(ShieldEngine.ShieldEvent event) {
        if (event != null && event.action() != ShieldEngine.Action.ALLOW) {
            if (EVENT_LOG.size() >= MAX_LOGGED_EVENTS) {
                EVENT_LOG.removeFirst();
            }
            EVENT_LOG.addLast(event);
        }
    }

    @Override
    public Connection connect(String url, Properties info) throws SQLException {
        if (!acceptsURL(url)) {
            return null;
        }
        ShieldRuntimeGuards guards = DEFAULT_GUARDS.get();
        if (guards == null) {
            throw new SQLException("OpenVeyra ShieldJdbcDriver is not configured; call configureDefaultGuards() first");
        }
        String delegateUrl = url.substring(URL_PREFIX.length());
        Connection raw = DriverManager.getConnection(delegateUrl, info);
        return wrap(raw, guards);
    }

    @Override
    public boolean acceptsURL(String url) {
        return url != null && url.startsWith(URL_PREFIX);
    }

    @Override
    public DriverPropertyInfo[] getPropertyInfo(String url, Properties info) {
        return new DriverPropertyInfo[0];
    }

    @Override
    public int getMajorVersion() {
        return 1;
    }

    @Override
    public int getMinorVersion() {
        return 0;
    }

    @Override
    public boolean jdbcCompliant() {
        return false;
    }

    @Override
    public Logger getParentLogger() throws SQLFeatureNotSupportedException {
        throw new SQLFeatureNotSupportedException("Parent logger not supported");
    }
}

