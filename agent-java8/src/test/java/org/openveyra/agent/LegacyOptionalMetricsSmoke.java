package org.openveyra.agent;

import java.lang.management.ManagementFactory;
import java.nio.ByteBuffer;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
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
            values.put("secret", 123L);
            bean.data = snapshot(values);
            require(!Java8TelemetryAgent.sample(id).contains("\"jdbcCount\":"), "unknown field rejected");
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
