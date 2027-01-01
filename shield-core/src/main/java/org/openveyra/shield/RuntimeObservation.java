package org.openveyra.shield;

import java.lang.management.ManagementFactory;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.management.ObjectName;
import javax.management.StandardMBean;
import javax.management.openmbean.CompositeData;
import javax.management.openmbean.CompositeDataSupport;
import javax.management.openmbean.CompositeType;
import javax.management.openmbean.OpenType;
import javax.management.openmbean.SimpleType;

/**
 * Opt-in, fixed-cardinality process-lifetime application metrics.
 * No URLs, SQL, message contents, exception classes, trace IDs or arbitrary labels.
 * Uses local JMX only; does not start a remote connector or perform network I/O.
 */
public final class RuntimeObservation {
    public enum Kind {
        HTTP("http"), JDBC("jdbc"), POOL("pool"),
        KAFKA_PUBLISH("kafkaPublish"), KAFKA_CONSUME("kafkaConsume");
        private final String prefix;
        Kind(String prefix) { this.prefix = prefix; }
    }

    public interface SnapshotMBean {
        CompositeData getSnapshot();
    }

    private static final String[] SUFFIXES = {
        "Count", "Errors", "TotalMicros", "MaxMicros",
        "Le1ms", "Le10ms", "Le100ms", "Le1000ms", "Over1000ms"
    };
    private static final long MAX_SAFE = 9_007_199_254_740_991L;
    private static final long MAX_MICROS = 86_400_000_000L;
    private static final long[][] COUNTERS = new long[Kind.values().length][SUFFIXES.length];
    private static final boolean ENABLED = register();

    private RuntimeObservation() {}
    public static boolean enabled() { return ENABLED; }

    private static boolean register() {
        try {
            if (!Boolean.getBoolean("openveyra.observe.enabled")) return false;
            var server = ManagementFactory.getPlatformMBeanServer();
            var name = new ObjectName("org.openveyra.observe:type=Runtime");
            if (server.isRegistered(name)) return false;
            server.registerMBean(new StandardMBean((SnapshotMBean) RuntimeObservation::snapshot,
                SnapshotMBean.class, false), name);
            return true;
        } catch (Exception | LinkageError ignored) {
            return false; // Observability must never prevent application execution.
        }
    }

    /** Starts a monotonic timer only when opted in. */
    public static long start() { return ENABLED ? System.nanoTime() : 0L; }

    /** Record completion (including a failed operation); no application data accepted. */
    public static void finish(Kind kind, long startedNanoTime, boolean failed) {
        if (ENABLED) record(kind, System.nanoTime() - startedNanoTime, failed);
    }

    /** For asynchronous integrations, supply elapsed nanoseconds from a monotonic clock. */
    public static void record(Kind kind, long elapsedNanos, boolean failed) {
        if (!ENABLED || kind == null || elapsedNanos < 0) return;
        long micros = Math.min(elapsedNanos / 1_000L, MAX_MICROS);
        long[] values = COUNTERS[kind.ordinal()];
        synchronized (values) {
            // Preserve count/histogram consistency at saturation; do not wrap counters.
            if (values[0] == MAX_SAFE || values[2] > MAX_SAFE - micros) return;
            values[0]++;
            if (failed) values[1]++;
            values[2] += micros;
            values[3] = Math.max(values[3], micros);
            int bucket = micros <= 1_000 ? 4 : micros <= 10_000 ? 5
                    : micros <= 100_000 ? 6 : micros <= 1_000_000 ? 7 : 8;
            values[bucket]++;
        }
    }

    private static CompositeData snapshot() {
        try {
            Map<String, Object> data = new LinkedHashMap<>();
            for (Kind kind : Kind.values()) {
                long[] values = COUNTERS[kind.ordinal()];
                synchronized (values) {
                    for (int i = 0; i < SUFFIXES.length; i++)
                        data.put(kind.prefix + SUFFIXES[i], values[i]);
                }
            }
            String[] keys = data.keySet().toArray(String[]::new);
            OpenType<?>[] types = new OpenType<?>[keys.length];
            java.util.Arrays.fill(types, SimpleType.LONG);
            var type = new CompositeType("OpenVeyraOperationMetrics", "Fixed operation metrics",
                keys, keys, types);
            return new CompositeDataSupport(type, data);
        } catch (Exception e) {
            throw new IllegalStateException("Operation metrics unavailable", e);
        }
    }
}
