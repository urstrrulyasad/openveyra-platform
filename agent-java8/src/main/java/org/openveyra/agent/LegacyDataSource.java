package org.openveyra.agent;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Objects;
import javax.sql.DataSource;

/**
 * Explicit Java 8+ adapter for standard DataSource acquisition. The application
 * retains the original pool for lifecycle management. No SQL or login data is
 * recorded, and the pool's Connection is returned without a second wrapper.
 */
public final class LegacyDataSource {
    private LegacyDataSource() {}

    public static DataSource wrap(DataSource pool) {
        Objects.requireNonNull(pool, "pool");
        if (!LegacyOperations.enabled()) return pool;
        if (Proxy.isProxyClass(pool.getClass()) && Proxy.getInvocationHandler(pool) instanceof Handler)
            return pool;
        // Proxy only the public JDBC interface. Forward methods added after Java 8
        // (e.g. createConnectionBuilder) to the actual pool rather than masking
        // its implementation with the interface's default method.
        return (DataSource) Proxy.newProxyInstance(DataSource.class.getClassLoader(),
                new Class<?>[]{DataSource.class}, new Handler(pool));
    }

    private static final class Handler implements InvocationHandler {
        private final DataSource pool;
        Handler(DataSource pool) { this.pool = pool; }

        @Override public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            String name = method.getName();
            if (method.getDeclaringClass() == Object.class) {
                switch (name) {
                    case "toString": return "OpenVeyra observed DataSource";
                    case "equals": return proxy == args[0];
                    case "hashCode": return System.identityHashCode(proxy);
                    default: throw new UnsupportedOperationException();
                }
            }
            if (!method.getDeclaringClass().isAssignableFrom(DataSource.class))
                throw new UnsupportedOperationException();
            if ("getConnection".equals(name)) return acquire(args);
            if (("isWrapperFor".equals(name) || "unwrap".equals(name))
                    && args[0] instanceof Class<?> && ((Class<?>) args[0]).isInstance(proxy))
                return "isWrapperFor".equals(name) ? Boolean.TRUE : proxy;
            try {
                return method.invoke(pool, args);
            } catch (InvocationTargetException failure) {
                throw failure.getCause();
            }
        }

        private Connection acquire(Object[] args) throws SQLException {
            long start = System.nanoTime();
            boolean failed = true;
            try {
                Connection result = args == null ? pool.getConnection()
                        : pool.getConnection((String) args[0], (String) args[1]);
                failed = result == null;
                return result;
            } finally {
                LegacyOperations.record(LegacyOperations.Kind.POOL, System.nanoTime() - start, failed);
            }
        }
    }
}
