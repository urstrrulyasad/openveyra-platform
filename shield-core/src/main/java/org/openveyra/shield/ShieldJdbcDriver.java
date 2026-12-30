package org.openveyra.shield;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.Driver;
import java.sql.DriverManager;
import java.sql.DriverPropertyInfo;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.Statement;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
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
    private static final CopyOnWriteArrayList<ShieldEngine.ShieldEvent> EVENT_LOG = new CopyOnWriteArrayList<>();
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

    public static java.util.List<ShieldEngine.ShieldEvent> recentEvents() {
        return java.util.List.copyOf(EVENT_LOG);
    }

    public static void clearEvents() {
        EVENT_LOG.clear();
    }

    /** Wraps an already-opened JDBC Connection with synchronous Shield SQL enforcement. */
    public static Connection wrap(Connection delegate, ShieldRuntimeGuards guards) {
        if (delegate == null || guards == null) {
            throw new IllegalArgumentException("Delegate connection and ShieldRuntimeGuards are required");
        }
        InvocationHandler handler = (proxy, method, args) -> {
            String name = method.getName();
            if (("prepareStatement".equals(name) || "prepareCall".equals(name))
                    && args != null && args.length > 0 && args[0] instanceof String sql) {
                ShieldRuntimeGuards.GuardDecision<Void> decision = guards.guardJdbcQuery(sql, true, () -> null);
                recordEvent(decision.event());
                if (!decision.executed()) {
                    throw new SQLException("OpenVeyra Shield blocked SQL operation: " + decision.event().reason(), "42000");
                }
                Object stmt = invoke(delegate, method, args);
                return stmt instanceof PreparedStatement ps ? wrapPreparedStatement(ps) : stmt;
            }
            Object res = invoke(delegate, method, args);
            if ("createStatement".equals(name) && res instanceof Statement st) {
                return wrapStatement(st, guards);
            }
            return res;
        };
        return (Connection) Proxy.newProxyInstance(
                ShieldJdbcDriver.class.getClassLoader(),
                new Class<?>[]{Connection.class},
                handler
        );
    }

    private static Statement wrapStatement(Statement delegate, ShieldRuntimeGuards guards) {
        InvocationHandler handler = (proxy, method, args) -> {
            if (EXEC_METHODS.contains(method.getName())
                    && args != null && args.length > 0 && args[0] instanceof String sql) {
                ShieldRuntimeGuards.GuardDecision<Void> decision = guards.guardJdbcQuery(sql, false, () -> null);
                recordEvent(decision.event());
                if (!decision.executed()) {
                    throw new SQLException("OpenVeyra Shield blocked unparameterized SQL: " + decision.event().reason(), "42000");
                }
            }
            return invoke(delegate, method, args);
        };
        return (Statement) Proxy.newProxyInstance(
                ShieldJdbcDriver.class.getClassLoader(),
                new Class<?>[]{Statement.class},
                handler
        );
    }

    private static PreparedStatement wrapPreparedStatement(PreparedStatement delegate) {
        InvocationHandler handler = (proxy, method, args) -> invoke(delegate, method, args);
        return (PreparedStatement) Proxy.newProxyInstance(
                ShieldJdbcDriver.class.getClassLoader(),
                new Class<?>[]{PreparedStatement.class},
                handler
        );
    }

    private static Object invoke(Object target, Method method, Object[] args) throws Throwable {
        try {
            return method.invoke(target, args);
        } catch (InvocationTargetException e) {
            throw e.getCause();
        }
    }

    private static void recordEvent(ShieldEngine.ShieldEvent event) {
        if (event != null && event.action() != ShieldEngine.Action.ALLOW) {
            if (EVENT_LOG.size() >= MAX_LOGGED_EVENTS) {
                EVENT_LOG.remove(0);
            }
            EVENT_LOG.add(event);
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
