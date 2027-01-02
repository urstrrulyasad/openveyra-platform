package org.openveyra.agent;

import java.lang.management.ManagementFactory;
import java.nio.ByteBuffer;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import javax.sql.DataSource;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.ArrayList;
import java.util.List;
import javax.management.MBeanServer;
import javax.management.ObjectName;
import javax.management.StandardMBean;
import javax.management.openmbean.CompositeData;
import javax.management.openmbean.CompositeDataSupport;
import javax.management.openmbean.CompositeType;
import javax.management.openmbean.OpenType;
import javax.management.openmbean.SimpleType;

/** Dependency-free Java 8 syntax smoke exercised by the Maven test suite. */
public final class LegacyOptionalMetricsSmoke {
    public interface SnapshotMBean { CompositeData getSnapshot(); }
    public static final class Snapshot implements SnapshotMBean {
        private CompositeData data;
        Snapshot(CompositeData data) { this.data = data; }
        public CompositeData getSnapshot() { return data; }
    }

    public static void main(String[] args) throws Exception {
        exercise();
        System.out.println("Legacy optional metrics and atomic health smoke passed");
    }

    static void exercise() throws Exception {
        String mem = "openveyra.observe.memory.enabled", ops = "openveyra.observe.enabled";
        String oldMem = System.getProperty(mem), oldOps = System.getProperty(ops);
        MBeanServer server = ManagementFactory.getPlatformMBeanServer();
        ObjectName name = new ObjectName("org.openveyra.observe:type=Runtime");
        if (server.isRegistered(name)) throw new AssertionError("Unexpected existing metrics MBean");
        try {
            System.clearProperty(mem);
            System.clearProperty(ops);
            String id = UUID.randomUUID().toString();
            CompletableFuture<String> disabled = new CompletableFuture<>();
            require(LegacyOperations.publish(() -> disabled) == disabled
                    && disabled.getNumberOfDependents() == 0, "disabled observer installed");
            require(LegacyOperations.call(LegacyOperations.Kind.JDBC, () -> 17) == 17, "disabled pass-through");
            LegacyOperations.record(LegacyOperations.Kind.HTTP, 1, false);
            String baseline = Java8TelemetryAgent.sample(id);
            require(baseline.contains("\"schemaVersion\":1") && !baseline.contains("nonHeap") && !baseline.contains("httpCount"), "opt-in only");
            System.setProperty(mem, "true");
            System.setProperty(ops, "true");
            ByteBuffer buffer = ByteBuffer.allocateDirect(4096);
            buffer.putInt(7);
            String enabled = Java8TelemetryAgent.sample(id);
            require(enabled.contains("\"schemaVersion\":3") && enabled.contains("\"nonHeapUsedBytes\":") && enabled.contains("\"metaspaceUsedBytes\":")
                    && enabled.contains("\"directBufferUsedBytes\":"), "memory metrics");
            require(!enabled.contains("\"httpCount\":"), "missing operation MBean omitted");
            checkLocalOperations(id);
            checkPoolAdapter(id);
            String[] prefixes = {"http", "jdbc", "pool", "kafkaPublish", "kafkaConsume"};
            String[] suffixes = {"Count", "Errors", "TotalMicros", "MaxMicros", "Le1ms",
                    "Le10ms", "Le100ms", "Le1000ms", "Over1000ms"};
            Map<String, Object> values = new LinkedHashMap<String, Object>();
            for (String prefix : prefixes) for (String suffix : suffixes) values.put(prefix + suffix, 0L);
            values.put("jdbcCount", 3L);
            values.put("jdbcLe1ms", 3L);
            values.put("jdbcTotalMicros", 300L);
            values.put("jdbcMaxMicros", 100L);
            Snapshot bean = new Snapshot(snapshot(values));
            server.registerMBean(new StandardMBean(bean, SnapshotMBean.class), name);
            String observed = Java8TelemetryAgent.sample(id);
            require(observed.contains("\"schemaVersion\":4") && observed.contains("\"jdbcCount\":3") && observed.contains("\"jdbcTotalMicros\":300")
                    && observed.contains("\"kafkaConsumeOver1000ms\":0"), "valid numeric operation snapshot");
            System.clearProperty(mem);
            String operationsOnly = Java8TelemetryAgent.sample(id);
            require(operationsOnly.contains("\"schemaVersion\":2") && operationsOnly.contains("\"jdbcCount\":3")
                    && !operationsOnly.contains("nonHeap"), "operation-only schema");
            System.setProperty(mem, "true");
            values.put("jdbcCount", -1L);
            bean.data = snapshot(values);
            require(!Java8TelemetryAgent.sample(id).contains("\"jdbcCount\":"), "negative rejected");
            values.put("jdbcCount", 3L);
            values.put("jdbcErrors", 9_007_199_254_740_992L);
            bean.data = snapshot(values);
            require(!Java8TelemetryAgent.sample(id).contains("\"jdbcCount\":"), "oversized value rejected");
            values.put("jdbcErrors", 0L);
            values.put("jdbcLe1ms", 2L);
            bean.data = snapshot(values);
            require(!Java8TelemetryAgent.sample(id).contains("\"jdbcCount\":"), "inconsistent histogram rejected");
            values.put("jdbcLe1ms", 3L);
            values.put("secret", 123L);
            bean.data = snapshot(values);
            require(!Java8TelemetryAgent.sample(id).contains("\"jdbcCount\":"), "unknown field rejected");
            server.unregisterMBean(name);
            require(Java8TelemetryAgent.sample(id).contains("\"httpCount\":5"), "local metrics after removal");
            System.clearProperty(ops);
            require(!Java8TelemetryAgent.sample(id).contains("\"httpCount\":"), "local export disabled");
            require(buffer.getInt(0) == 7, "direct buffer remains live");
        } finally {
            if (server.isRegistered(name)) server.unregisterMBean(name);
            restore(mem, oldMem);
            restore(ops, oldOps);
        }
        Java8TelemetryAgent.resetCountersForTest();
        ExecutorService pool = Executors.newFixedThreadPool(4);
        try {
            List<Future<?>> futures = new ArrayList<Future<?>>();
            for (int i = 0; i < 100; i++) {
                final int index = i;
                futures.add(pool.submit(() -> Java8TelemetryAgent.recordOutcome(index % 2 == 0 ? 204 : 503, index + 1)));
            }
            for (Future<?> f : futures) f.get();
            Java8TelemetryAgent.Health health = Java8TelemetryAgent.health();
            require(health.sentCount() == 50 && health.failureCount() == 50
                    && health.lastSuccessEpochMs() == 99, "coherent concurrent health snapshot");
            Java8TelemetryAgent.recordOutcome(503, 101);
            require(health.failureCount() == 50 && Java8TelemetryAgent.health().failureCount() == 51
                    && Java8TelemetryAgent.health().lastSuccessEpochMs() == 99, "snapshot immutable");
        } finally {
            pool.shutdownNow();
            Java8TelemetryAgent.resetCountersForTest();
        }
    }

    private static void checkLocalOperations(String id) throws Exception {
        String secret = "private-operation-data";
        for (long micros : new long[]{1_000, 10_000, 100_000, 1_000_000, 1_000_001})
            LegacyOperations.record(LegacyOperations.Kind.HTTP, micros * 1_000, micros > 1_000_000);
        LegacyOperations.record(LegacyOperations.Kind.HTTP, -1, false);
        LegacyOperations.record(LegacyOperations.Kind.POOL, Long.MAX_VALUE, false);
        final java.sql.SQLException failure = new java.sql.SQLException(secret);
        try {
            LegacyOperations.call(LegacyOperations.Kind.JDBC, () -> { throw failure; });
            throw new AssertionError("checked failure swallowed");
        } catch (java.sql.SQLException expected) {
            require(expected == failure, "checked exception identity");
        }
        require(LegacyOperations.call(LegacyOperations.Kind.JDBC, () -> secret) == secret, "result identity");
        CompletableFuture<String> stage = new CompletableFuture<>();
        require(LegacyOperations.publish(() -> stage) == stage, "future identity");
        require(Java8TelemetryAgent.sample(id).contains("\"kafkaPublishCount\":0"), "premature publication");
        stage.complete(secret);
        LegacyOperations.publish(() -> new CompletableFuture<String>()).cancel(false);
        LegacyOperations.publish(() -> new CompletableFuture<String>()).completeExceptionally(failure);
        RuntimeException rejected = new RuntimeException(secret);
        try {
            LegacyOperations.publish(() -> { throw rejected; });
            throw new AssertionError("submission failure swallowed");
        } catch (RuntimeException expected) {
            require(expected == rejected, "submission failure identity");
        }
        ExecutorService threads = Executors.newFixedThreadPool(4);
        try {
            List<Future<?>> work = new ArrayList<>();
            for (int i = 0; i < 100; i++) {
                work.add(threads.submit(() -> LegacyOperations.call(LegacyOperations.Kind.KAFKA_CONSUME, () -> 1)));
            }
            for (Future<?> f : work) f.get();
        } finally { threads.shutdownNow(); }
        String sample = Java8TelemetryAgent.sample(id);
        for (String field : new String[]{"schemaVersion:4", "httpCount:5", "httpErrors:1",
                "httpLe1ms:1", "httpLe10ms:1", "httpLe100ms:1", "httpLe1000ms:1", "httpOver1000ms:1",
                "httpTotalMicros:2111001", "httpMaxMicros:1000001", "jdbcCount:2", "jdbcErrors:1",
                "poolMaxMicros:86400000000", "kafkaPublishCount:4", "kafkaPublishErrors:3",
                "kafkaConsumeCount:100"}) {
            require(sample.replace("}", ",").contains("\"" + field.replace(":", "\":") + ","),
                    "missing operation metric " + field);
        }
        require(!sample.contains(secret) && !sample.contains("SQLException") && sample.length() < 4096,
                "sensitive or oversized payload");
        System.clearProperty("openveyra.observe.memory.enabled");
        require(Java8TelemetryAgent.sample(id).contains("\"schemaVersion\":2"), "operation-only sample");
        System.setProperty("openveyra.observe.memory.enabled", "true");
    }

    private static void checkPoolAdapter(String id) throws Exception {
        final String secret = "synthetic-login-marker";
        final SQLException failure = new SQLException(secret);
        final Connection connection = (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),
                new Class<?>[]{Connection.class}, (p,m,a) -> { throw new AssertionError("Connection was touched"); });
        final int[] attempts = {0};
        DataSource raw = (DataSource) Proxy.newProxyInstance(DataSource.class.getClassLoader(),
                new Class<?>[]{DataSource.class}, (p,m,a) -> {
                    switch (m.getName()) {
                        case "getConnection":
                            int call = ++attempts[0];
                            if (call == 2) require(a.length == 2 && secret.equals(a[0]) && secret.equals(a[1]),"login arguments");
                            else require(a == null, "wrong connection overload");
                            if (call == 3) throw failure;
                            return call == 4 ? null : connection;
                        case "getLoginTimeout": return 42;
                        case "setLoginTimeout":
                        case "createConnectionBuilder": throw failure;
                        case "toString": return secret;
                        default: throw new AssertionError("Unexpected delegate call");
                    }
                });
        System.clearProperty("openveyra.observe.enabled");
        require(LegacyDataSource.wrap(raw) == raw,"disabled pool should not be wrapped");
        System.setProperty("openveyra.observe.enabled","true");
        DataSource observed = LegacyDataSource.wrap(raw);
        require(observed != raw && observed == LegacyDataSource.wrap(observed),"pool double wrapping");
        require(observed.equals(observed) && !observed.equals(raw) && !observed.toString().contains(secret),"wrapper identity");
        require(observed.isWrapperFor(DataSource.class) && observed.unwrap(DataSource.class) == observed,"JDBC wrapper");
        require(observed.getLoginTimeout() == 42, "timeout not delegated");
        try {
            observed.setLoginTimeout(3);
            throw new AssertionError("delegate failure swallowed");
        } catch (SQLException expected) { require(expected == failure, "metadata exception identity"); }
        try {
            DataSource.class.getMethod("createConnectionBuilder").invoke(observed);
            throw new AssertionError("builder should reach the pool");
        } catch (NoSuchMethodException java8) {
            // Not available until JDBC 4.3.
        } catch (java.lang.reflect.InvocationTargetException expected) {
            require(expected.getCause() == failure, "pool builder was masked");
        }
        require(observed.getConnection() == connection, "default acquisition");
        require(observed.getConnection(secret, secret) == connection,"login acquisition");
        try {
            observed.getConnection();
            throw new AssertionError("pool failure swallowed");
        } catch (SQLException expected) { require(expected == failure,"pool exception identity"); }
        require(observed.getConnection() == null && attempts[0] == 4, "null or duplicate acquisition");
        System.clearProperty("openveyra.observe.enabled");
        require(observed.getConnection() == connection && attempts[0] == 5, "disabled delegation");
        System.setProperty("openveyra.observe.enabled","true");
        // checkLocalOperations has already recorded one synthetic pool sample.
        String sample = Java8TelemetryAgent.sample(id);
        require(sample.contains("\"poolCount\":5,") && sample.contains("\"poolErrors\":2,"),
                "unexpected pool totals");
        require(!sample.contains(secret) && !sample.contains("SQLException"), "login data leaked");
    }

    private static CompositeData snapshot(Map<String, Object> values) throws Exception {
        String[] names = values.keySet().toArray(new String[values.size()]);
        OpenType<?>[] types = new OpenType<?>[names.length];
        java.util.Arrays.fill(types, SimpleType.LONG);
        CompositeType type = new CompositeType("snapshot", "snapshot", names, names, types);
        return new CompositeDataSupport(type, values);
    }
    private static void restore(String key, String value) {
        if (value == null) System.clearProperty(key); else System.setProperty(key, value);
    }
    private static void require(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }
}
