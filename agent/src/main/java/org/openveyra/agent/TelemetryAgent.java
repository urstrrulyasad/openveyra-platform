package org.openveyra.agent;

import java.lang.instrument.Instrumentation;
import java.lang.management.*;
import java.net.URI;
import java.net.http.*;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.*;

public final class TelemetryAgent {
    private TelemetryAgent() {}

    public static void premain(String args, Instrumentation instrumentation) {
        // Fail open: instrumentation must never prevent the host JVM from starting.
        try {
            String endpoint = System.getenv("OPENVEYRA_ENDPOINT");
            if (endpoint == null || endpoint.isBlank()) return;
            URI uri = URI.create(endpoint);
            String token = System.getenv("OPENVEYRA_TOKEN");
            if (!validEndpoint(uri) || token == null || token.isBlank()) {
                System.err.println("[openveyra] disabled: invalid endpoint or missing token");
                return;
            }
            int interval = parseInterval(System.getenv("OPENVEYRA_INTERVAL_SECONDS"));
            String id = UUID.randomUUID().toString();
            HttpClient client = HttpClient.newBuilder()
                    .connectTimeout(Duration.ofSeconds(2))
                    .followRedirects(HttpClient.Redirect.NEVER).build();
            ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "openveyra-telemetry");
                t.setDaemon(true);
                return t;
            });
            scheduler.scheduleWithFixedDelay(() -> {
                try {
                    HttpRequest request = HttpRequest.newBuilder(uri)
                        .timeout(Duration.ofSeconds(3))
                        .header("Content-Type", "application/json")
                        .header("Authorization", "Bearer " + token)
                        .POST(HttpRequest.BodyPublishers.ofString(sample(id))).build();
                    client.send(request, HttpResponse.BodyHandlers.discarding());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (Exception ignored) {
                    // No logging of URLs, payloads, tokens or unbounded retry queues.
                }
            }, 0, interval, TimeUnit.SECONDS);
            Runtime.getRuntime().addShutdownHook(new Thread(scheduler::shutdownNow,
                    "openveyra-shutdown"));
        } catch (Exception e) {
            System.err.println("[openveyra] disabled: initialization failed");
        }
    }

    static boolean validEndpoint(URI uri) {
        if (uri.getHost() == null || uri.getUserInfo() != null || uri.getFragment() != null
                || uri.getQuery() != null) return false;
        if ("https".equalsIgnoreCase(uri.getScheme())) return true;
        return "http".equalsIgnoreCase(uri.getScheme()) &&
                ("127.0.0.1".equals(uri.getHost()) || "[::1]".equals(uri.getHost()));
    }

    static int parseInterval(String raw) {
        if (raw == null) return 10;
        int value = Integer.parseInt(raw);
        if (value < 1 || value > 300) throw new IllegalArgumentException("interval out of range");
        return value;
    }

    static String sample(String id) {
        MemoryUsage heap = ManagementFactory.getMemoryMXBean().getHeapMemoryUsage();
        long gcCount = 0, gcMillis = 0;
        for (GarbageCollectorMXBean gc : ManagementFactory.getGarbageCollectorMXBeans()) {
            if (gc.getCollectionCount() >= 0) gcCount += gc.getCollectionCount();
            if (gc.getCollectionTime() >= 0) gcMillis += gc.getCollectionTime();
        }
        ThreadMXBean threads = ManagementFactory.getThreadMXBean();
        RuntimeMXBean runtime = ManagementFactory.getRuntimeMXBean();
        long cpuNanos = -1;
        if (ManagementFactory.getOperatingSystemMXBean() instanceof
                com.sun.management.OperatingSystemMXBean os) cpuNanos = os.getProcessCpuTime();
        // id is generated locally as a UUID. No application identifiers, hostnames or dumps.
        return "{\"schemaVersion\":1,\"instanceId\":\"" + id +
                "\",\"timestampEpochMs\":" + System.currentTimeMillis() +
                ",\"uptimeMs\":" + runtime.getUptime() +
                ",\"heapUsedBytes\":" + heap.getUsed() +
                ",\"heapCommittedBytes\":" + heap.getCommitted() +
                ",\"heapMaxBytes\":" + heap.getMax() +
                ",\"liveThreads\":" + threads.getThreadCount() +
                ",\"gcCollections\":" + gcCount +
                ",\"gcCollectionTimeMs\":" + gcMillis +
                ",\"processCpuTimeNs\":" + cpuNanos + "}";
    }
}
