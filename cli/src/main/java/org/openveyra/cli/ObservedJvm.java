package org.openveyra.cli;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URI;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;

/** Authenticated collector adapter. Only typed measurements leave the management process. */
final class ObservedJvm {
    private ObservedJvm() {}
    private static final long RETENTION_MS = 15 * 60_000L;
    record Measurement(long used, long max, long gcMs, long uptime, long threads,
                               Long processors, Long receivedAt) {}

    static Measurement read(String id, int port, Supplier<char[]> prompt) throws IOException {
        return read(id, port, null, prompt);
    }

    static Measurement read(String id, int port, Long receivedAt, Supplier<char[]> prompt) throws IOException {
        if (receivedAt != null) requireFresh(receivedAt, System.currentTimeMillis());
        if (id == null || !UUID.fromString(id).toString().equals(id) || port < 1 || port > 65535 || prompt == null)
            throw invalid();
        char[] token = prompt.get();
        try {
            if (!validToken(token)) throw new IOException("Invalid read credential");
            return select(readSnapshot(port, token), id, receivedAt, System.currentTimeMillis());
        } finally {
            if (token != null) Arrays.fill(token, (char)0);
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

    private static void requireFresh(long receivedAt, long now) throws IOException {
        if (receivedAt < 1 || receivedAt > now || now - receivedAt > RETENTION_MS) throw invalid();
    }

    // The collector includes latest as the last history item. Count history
    // matches only: two rows can share a millisecond, even on the same JVM.
    private static Map<?,?> retained(Map<?,?> entry, Map<?,?> latest, String id, long wanted) throws IOException {
        if (!(entry.get("history") instanceof List<?> history) || history.isEmpty() || history.size() > 60
                || !latest.equals(history.get(history.size() - 1))) throw invalid();
        Map<?,?> match = null;
        for (var row : history) {
            if (!(row instanceof Map<?,?> sample) || !id.equals(sample.get("instanceId"))) throw invalid();
            if (metric(sample, "receivedAtEpochMs", 1) != wanted) continue;
            if (match != null) throw invalid();
            match = sample;
        }
        if (match == null) throw invalid();
        return match;
    }

    private static Measurement select(Object snapshot, String id, Long wanted, long now) throws IOException {
        if (!(snapshot instanceof Map<?, ?> root) || !(root.get("instances") instanceof List<?> fleet)
                || fleet.size() > 64) throw invalid();
        Map<?, ?> chosen = null;
        for (Object instance : fleet) {
            if (!(instance instanceof Map<?, ?> entry) || !(entry.get("latest") instanceof Map<?, ?> latest))
                throw invalid();
            if (!id.equals(latest.get("instanceId"))) continue;
            if (chosen != null) throw invalid();
            chosen = wanted == null ? latest : retained(entry, latest, id, wanted);
        }
        if (chosen == null) throw invalid();
        long version = metric(chosen,"schemaVersion",1);
        if (version > 8) throw invalid();
        for (String field : List.of("hikariPools","hikariActive","hikariIdle","hikariWaiting")) {
            if (version <= 4) {
                if (chosen.containsKey(field)) throw invalid();
            } else {
                boolean pools = field.equals("hikariPools");
                if (metric(chosen,field,pools ? 1 : 0) > (pools ? 64 : 1_000_000)) throw invalid();
            }
        }
        long receivedAt = metric(chosen,"receivedAtEpochMs",1);
        requireFresh(receivedAt, now);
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

}
