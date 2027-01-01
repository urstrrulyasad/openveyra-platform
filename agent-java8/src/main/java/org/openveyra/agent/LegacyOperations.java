package org.openveyra.agent;

import java.util.concurrent.CompletionStage;
import java.util.function.Supplier;
import javax.management.openmbean.CompositeData;

/**
 * Explicit Java 8/11 integrations. Only bounded numeric summaries are retained.
 * Application code must use the agent's class, not a second isolated copy.
 */
public final class LegacyOperations {
    public enum Kind {
        HTTP("http"), JDBC("jdbc"), POOL("pool"),
        KAFKA_PUBLISH("kafkaPublish"), KAFKA_CONSUME("kafkaConsume");
        private final String prefix;
        Kind(String prefix) { this.prefix = prefix; }
    }

    @FunctionalInterface
    public interface Action<T, E extends Exception> {
        T run() throws E;
    }

    private static final String[] SUFFIXES = {
        "Count", "Errors", "TotalMicros", "MaxMicros",
        "Le1ms", "Le10ms", "Le100ms", "Le1000ms", "Over1000ms"
    };
    private static final long MAX_SAFE = 9_007_199_254_740_991L;
    private static final long[][] COUNTERS = new long[Kind.values().length][SUFFIXES.length];

    private LegacyOperations() {}

    private static boolean enabled() {
        try { return Boolean.getBoolean("openveyra.observe.enabled"); }
        catch (SecurityException denied) { return false; }
    }

    /** Count thrown exceptions as failures; never translate, log or retry them. */
    public static <T, E extends Exception> T call(Kind kind, Action<T, E> action) throws E {
        if (kind == null || !enabled()) return action.run();
        long start = System.nanoTime();
        boolean failed = true;
        try {
            T result = action.run();
            failed = false;
            return result;
        } finally {
            record(kind, System.nanoTime() - start, failed);
        }
    }

    /** Time through acknowledgement or cancellation, returning the original future. */
    public static <F extends CompletionStage<?>> F publish(Supplier<F> send) {
        if (!enabled()) return send.get();
        long start = System.nanoTime();
        F stage;
        try {
            stage = send.get();
        } catch (RuntimeException | Error failure) {
            record(Kind.KAFKA_PUBLISH, System.nanoTime() - start, true);
            throw failure;
        }
        if (stage == null) {
            record(Kind.KAFKA_PUBLISH, System.nanoTime() - start, true);
            return null;
        }
        try {
            stage.whenComplete((ignored, failure) ->
                    record(Kind.KAFKA_PUBLISH, System.nanoTime() - start, failure != null));
        } catch (RuntimeException | LinkageError unavailable) {
            // A nonstandard stage may refuse observers. Never resubmit a send.
        }
        return stage;
    }

    /** For callback or HTTP status based integrations, use elapsed monotonic nanoseconds. */
    public static void record(Kind kind, long elapsedNanos, boolean failed) {
        if (kind == null || elapsedNanos < 0 || !enabled()) return;
        long micros = Math.min(elapsedNanos / 1_000L, 86_400_000_000L);
        long[] row = COUNTERS[kind.ordinal()];
        synchronized (row) {
            if (row[0] == MAX_SAFE || row[2] > MAX_SAFE - micros) return;
            row[0]++;
            if (failed) row[1]++;
            row[2] += micros;
            row[3] = Math.max(row[3], micros);
            int bucket = micros <= 1_000 ? 4 : micros <= 10_000 ? 5
                    : micros <= 100_000 ? 6 : micros <= 1_000_000 ? 7 : 8;
            row[bucket]++;
        }
    }

    // A supplied MBean remains authoritative. Never combine two producers or fall
    // back to internal counters when a registered MBean provides invalid data.
    static String encode(CompositeData external) {
        Kind[] kinds = Kind.values();
        if (external != null && external.getCompositeType().keySet().size() != kinds.length * SUFFIXES.length)
            return "";
        StringBuilder result = new StringBuilder();
        boolean observed = false;
        for (Kind kind : kinds) {
            long[] snapshot;
            if (external == null) {
                long[] row = COUNTERS[kind.ordinal()];
                synchronized (row) { snapshot = row.clone(); }
                observed |= snapshot[0] != 0;
            } else {
                snapshot = new long[SUFFIXES.length];
                for (int i = 0; i < SUFFIXES.length; i++) {
                    Object value = external.get(kind.prefix + SUFFIXES[i]);
                    if (!(value instanceof Long)) return "";
                    snapshot[i] = (Long) value;
                    if (snapshot[i] < 0 || snapshot[i] > MAX_SAFE) return "";
                }
                // Don't let a malformed optional provider invalidate an entire JVM sample.
                if (snapshot[1] > snapshot[0] || snapshot[3] > snapshot[2]
                        || snapshot[3] > 86_400_000_000L || (snapshot[0] == 0 && snapshot[2] != 0)) return "";
                long remaining = snapshot[0];
                for (int i = 4; i < snapshot.length; i++) remaining -= snapshot[i];
                if (remaining != 0) return "";
            }
            for (int i = 0; i < SUFFIXES.length; i++) {
                result.append(",\"").append(kind.prefix).append(SUFFIXES[i]).append("\":").append(snapshot[i]);
            }
        }
        // Keep the original schema if opted in but nothing has been measured.
        return external != null || observed ? result.toString() : "";
    }
}
