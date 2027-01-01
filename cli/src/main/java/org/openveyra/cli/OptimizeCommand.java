package org.openveyra.cli;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.lang.management.ManagementFactory;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URI;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;

/** Fixed local read endpoint, never changes JVM flags or guesses target information. */
final class OptimizeCommand {
    private static final long RETENTION_MS = 15 * 60_000L;
    private record Measurement(long used, long max, long gcMs, long uptime, long threads,
                               Long processors, Long receivedAt) {}
    private OptimizeCommand() {}
    static int run(String[] args, PrintStream out, PrintStream err) {
        var console = System.console();
        return run(args, out, err, console == null ? null : () -> console.readPassword("Collector read token: "));
    }

    static int run(String[] args, PrintStream out, PrintStream err, Supplier<char[]> prompt) {
        if (args.length > 1 && "--compare".equals(args[1])) return TuningComparison.run(args, out, err);
        char[] token = null;
        try {
            boolean json = false, self = false;
            String id = null;
            int port = 0;
            var seen = new HashSet<String>();
            for (int i = 1; i < args.length; i++) {
                String flag = args[i];
                if (!seen.add(flag)) throw new IllegalArgumentException();
                switch (flag) {
                    case "--json" -> json = true;
                    case "--self" -> self = true;
                    case "--instance" -> {
                        if (++i >= args.length || !UUID.fromString(args[i]).toString().equals(args[i]))
                            throw new IllegalArgumentException();
                        id = args[i];
                    }
                    case "--port" -> {
                        if (++i >= args.length || !args[i].matches("[0-9]{1,5}")) throw new IllegalArgumentException();
                        port = Integer.parseInt(args[i]);
                        if (port < 1 || port > 65535) throw new IllegalArgumentException();
                    }
                    default -> throw new IllegalArgumentException();
                }
            }
            if ((id == null) != (port == 0) || self && id != null) throw new IllegalArgumentException();
            Measurement measurement;
            if (id == null) {
                var memory = ManagementFactory.getMemoryMXBean().getHeapMemoryUsage();
                long gc = 0;
                boolean knownGc = false;
                for (var bean : ManagementFactory.getGarbageCollectorMXBeans()) {
                    long value = bean.getCollectionTime();
                    if (value >= 0) { gc += value; knownGc = true; }
                }
                if (!knownGc) gc = -1;
                measurement = new Measurement(memory.getUsed(), memory.getMax(), gc,
                        ManagementFactory.getRuntimeMXBean().getUptime(),
                        ManagementFactory.getThreadMXBean().getThreadCount(),
                        (long) ManagementFactory.getOperatingSystemMXBean().getAvailableProcessors(), null);
            } else {
                if (prompt == null) throw new IOException("Interactive terminal required");
                token = prompt.get();
                if (!validToken(token)) throw new IOException("Invalid read credential");
                measurement = select(readSnapshot(port, token), id, System.currentTimeMillis());
            }
            report(measurement, id, json, out);
            return 0;
        } catch (Exception denied) {
            err.println("Optimization advice unavailable. Check arguments, local collector access and retained target sample.");
            return 2;
        } finally {
            if (token != null) Arrays.fill(token, '\0');
        }
    }

    private static boolean validToken(char[] token) {
        if (token == null || token.length < 16 || token.length > 128) return false;
        for (char ch : token) if (ch < 33 || ch > 126) return false;
        return true;
    }

    private static Object readSnapshot(int port, char[] token) throws IOException {
        var connection = (HttpURLConnection) URI.create("http://127.0.0.1:" + port + "/api/v1/instances")
                .toURL().openConnection(Proxy.NO_PROXY);
        try {
            long start = System.nanoTime();
            connection.setInstanceFollowRedirects(false);
            connection.setUseCaches(false);
            connection.setConnectTimeout(2000);
            connection.setReadTimeout(2000);
            connection.setRequestMethod("GET");
            connection.setRequestProperty("Authorization", "Bearer " + new String(token));
            connection.setRequestProperty("Accept", "application/json");
            if (connection.getResponseCode() != 200 || connection.getContentLengthLong() > BoundedJson.MAX_BYTES)
                throw new IOException("Collector refused");
            try (var in = connection.getInputStream(); var bytes = new ByteArrayOutputStream()) {
                byte[] buffer = new byte[8192];
                for (int n; (n = in.read(buffer)) != -1;) {
                    if (System.nanoTime() - start > 5_000_000_000L || bytes.size() + n > BoundedJson.MAX_BYTES)
                        throw new IOException("Collector response exceeded bound");
                    bytes.write(buffer, 0, n);
                }
                return BoundedJson.readCollectorSnapshot(bytes.toByteArray());
            }
        } finally { connection.disconnect(); }
    }

    private static Measurement select(Object snapshot, String id, long now) throws IOException {
        if (!(snapshot instanceof Map<?, ?> root) || !(root.get("instances") instanceof List<?> fleet)
                || fleet.size() > 64) throw invalid();
        Map<?, ?> chosen = null;
        for (Object instance : fleet) {
            if (!(instance instanceof Map<?, ?> entry) || !(entry.get("latest") instanceof Map<?, ?> latest))
                throw invalid();
            if (!id.equals(latest.get("instanceId"))) continue;
            if (chosen != null) throw invalid();
            chosen = latest;
        }
        if (chosen == null) throw invalid();
        long version = metric(chosen,"schemaVersion",1);
        if (version > 4) throw invalid();
        long receivedAt = metric(chosen,"receivedAtEpochMs",1);
        if (receivedAt > now || now - receivedAt > RETENTION_MS) throw invalid();
        long used = metric(chosen,"heapUsedBytes",0), committed = metric(chosen,"heapCommittedBytes",0);
        long max = metric(chosen,"heapMaxBytes",-1);
        if (used > committed || max >= 0 && committed > max) throw invalid();
        return new Measurement(used, max, metric(chosen,"gcCollectionTimeMs",0),
                metric(chosen,"uptimeMs",0), metric(chosen,"liveThreads",0), null, receivedAt);
    }
    private static long metric(Map<?, ?> fields, String name, long minimum) throws IOException {
        if (!(fields.get(name) instanceof Long n) || n < minimum || n > 9_007_199_254_740_991L) throw invalid();
        return n;
    }
    private static IOException invalid() { return new IOException("Invalid or absent target sample"); }

    private static String pct(long numerator, long denominator) {
        return denominator <= 0 || numerator < 0 ? "null" : String.format(Locale.ROOT,"%.1f",100.0 * numerator / denominator);
    }
    private static void report(Measurement m, String id, boolean json, PrintStream out) {
        String heap = pct(m.used(), m.max()), gc = pct(m.gcMs(), m.uptime());
        String advice = !gc.equals("null") && m.gcMs() >= 0.05 * m.uptime()
                ? "Lifetime GC time ratio is elevated; inspect GC logs and benchmark heap or collector options supported by the application JDK."
                : !heap.equals("null") && m.used() >= 0.8 * m.max()
                ? "Heap occupancy is high; inspect allocation rate and benchmark heap sizing."
                : "Review time-series evidence and benchmark before proposing any flags; a single sample cannot establish workload health.";
        if (heap.equals("null") || gc.equals("null")) advice = "Some measurements are unavailable. " + advice;
        if (json) {
            out.printf(Locale.ROOT,
                    "{\"source\":\"%s\",\"target\":\"%s\",\"receivedAtEpochMs\":%s,\"autoMutation\":false,"
                    + "\"measured\":{\"heapUsedPct\":%s,\"gcTimePct\":%s,\"liveThreads\":%d,\"processors\":%s},\"recommendation\":\"%s\"}%n",
                    id == null ? "mxbean-live" : "tenant-telemetry", id == null ? "self" : id,
                    m.receivedAt(), heap, gc, m.threads(), m.processors(), advice);
        } else {
            out.println("Target             : " + (id == null ? "CLI JVM (self)" : id + " (retained sample at " + java.time.Instant.ofEpochMilli(m.receivedAt()) + ")"));
            out.printf("Measured heap / lifetime GC : %s / %s (threads=%d)%n",
                    heap.equals("null") ? "unavailable" : heap + "%", gc.equals("null") ? "unavailable" : gc + "%", m.threads());
            out.println("Auto-mutation      : disabled");
            out.println("Recommendation     : " + advice);
        }
    }
}
