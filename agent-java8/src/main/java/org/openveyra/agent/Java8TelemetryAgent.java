package org.openveyra.agent;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import java.io.OutputStream;
import java.lang.instrument.Instrumentation;
import java.lang.management.GarbageCollectorMXBean;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryUsage;
import java.lang.management.RuntimeMXBean;
import java.lang.management.ThreadMXBean;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Dependency-free Java 8/11-compatible telemetry agent emitting OpenVeyra v1 JSON samples.
 * Fails open on configuration or transport errors; never logs tokens, URLs, or payloads.
 */
public final class Java8TelemetryAgent {
    private static final AtomicLong SENT_COUNT = new AtomicLong();
    private static final AtomicLong FAILURE_COUNT = new AtomicLong();
    private static final AtomicInteger LAST_STATUS = new AtomicInteger();
    private static final AtomicLong LAST_SUCCESS_MS = new AtomicLong();

    private Java8TelemetryAgent() {}

    public static long sentCount() { return SENT_COUNT.get(); }
    public static long failureCount() { return FAILURE_COUNT.get(); }
    public static int lastStatusCode() { return LAST_STATUS.get(); }
    public static long lastSuccessEpochMs() { return LAST_SUCCESS_MS.get(); }

    static void recordOutcome(int status, long nowMs) {
        LAST_STATUS.set(status);
        if (status >= 200 && status < 300) {
            SENT_COUNT.incrementAndGet();
            LAST_SUCCESS_MS.set(nowMs);
        } else {
            FAILURE_COUNT.incrementAndGet();
        }
    }

    static void resetCountersForTest() {
        SENT_COUNT.set(0);
        FAILURE_COUNT.set(0);
        LAST_STATUS.set(0);
        LAST_SUCCESS_MS.set(0);
    }

    public static void premain(String args, Instrumentation instrumentation) {
        // Protection is explicit and independent of optional telemetry configuration.
        // Requested protection must fail closed if the JVM cannot install it.
        LegacyDeserializationShield.configure(args);
        try {
            String endpoint = System.getenv("OPENVEYRA_ENDPOINT");
            if (endpoint == null || endpoint.trim().isEmpty()) {
                return;
            }
            final URI uri = URI.create(endpoint.trim());
            final String token = System.getenv("OPENVEYRA_TOKEN");
            if (!validEndpoint(uri) || token == null || token.trim().isEmpty()) {
                System.err.println("[openveyra-java8] disabled: invalid endpoint or missing token");
                return;
            }
            final int interval = parseInterval(System.getenv("OPENVEYRA_INTERVAL_SECONDS"));
            final String id = UUID.randomUUID().toString();
            final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(new ThreadFactory() {
                @Override
                public Thread newThread(Runnable r) {
                    Thread t = new Thread(r, "openveyra-telemetry-j8");
                    t.setDaemon(true);
                    return t;
                }
            });
            scheduler.scheduleWithFixedDelay(new Runnable() {
                @Override
                public void run() {
                    try {
                        sendOnce(uri, token, sample(id));
                    } catch (Exception | LinkageError ignored) {
                        recordOutcome(0, System.currentTimeMillis());
                    }
                }
            }, 0, interval, TimeUnit.SECONDS);
            Runtime.getRuntime().addShutdownHook(new Thread(new Runnable() {
                @Override
                public void run() {
                    scheduler.shutdownNow();
                }
            }, "openveyra-shutdown-j8"));
        } catch (Exception e) {
            System.err.println("[openveyra-java8] disabled: initialization failed");
        }
    }

    static int sendOnce(URI uri, String token, String payload) {
        HttpURLConnection conn = null;
        try {
            // Cleartext telemetry is accepted only for loopback endpoints.
            // Bypass any global/system proxy for this local bearer credential.
            conn = (HttpURLConnection) ("http".equalsIgnoreCase(uri.getScheme())
                    ? uri.toURL().openConnection(Proxy.NO_PROXY) : uri.toURL().openConnection());
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(2000);
            conn.setReadTimeout(3000);
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setRequestProperty("Authorization", "Bearer " + token);
            if (conn instanceof HttpsURLConnection) {
                SSLContext tls = SSLContext.getInstance("TLSv1.2");
                tls.init(null, null, null);
                ((HttpsURLConnection) conn).setSSLSocketFactory(tls.getSocketFactory());
            }
            byte[] bytes = payload.getBytes(StandardCharsets.UTF_8);
            conn.setFixedLengthStreamingMode(bytes.length);
            OutputStream out = conn.getOutputStream();
            try {
                out.write(bytes);
                out.flush();
            } finally {
                out.close();
            }
            int code = conn.getResponseCode();
            recordOutcome(code, System.currentTimeMillis());
            return code;
        } catch (Exception ignored) {
            recordOutcome(0, System.currentTimeMillis());
            return 0;
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    static boolean validEndpoint(URI uri) {
        if (uri == null || uri.getHost() == null || uri.getUserInfo() != null
                || uri.getFragment() != null || uri.getQuery() != null) {
            return false;
        }
        String scheme = uri.getScheme();
        if ("https".equalsIgnoreCase(scheme)) {
            return true;
        }
        return "http".equalsIgnoreCase(scheme)
                && ("127.0.0.1".equals(uri.getHost()) || "[::1]".equals(uri.getHost()));
    }

    static int parseInterval(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return 10;
        }
        int value = Integer.parseInt(raw.trim());
        if (value < 1 || value > 300) {
            throw new IllegalArgumentException("interval out of range");
        }
        return value;
    }

    static String sample(String id) {
        MemoryUsage heap = ManagementFactory.getMemoryMXBean().getHeapMemoryUsage();
        long gcCount = 0;
        long gcMillis = 0;
        List<GarbageCollectorMXBean> gcs = ManagementFactory.getGarbageCollectorMXBeans();
        for (int i = 0; i < gcs.size(); i++) {
            GarbageCollectorMXBean gc = gcs.get(i);
            if (gc.getCollectionCount() >= 0) {
                gcCount += gc.getCollectionCount();
            }
            if (gc.getCollectionTime() >= 0) {
                gcMillis += gc.getCollectionTime();
            }
        }
        ThreadMXBean threads = ManagementFactory.getThreadMXBean();
        RuntimeMXBean runtime = ManagementFactory.getRuntimeMXBean();
        long cpuNanos = -1;
        if (ManagementFactory.getOperatingSystemMXBean() instanceof com.sun.management.OperatingSystemMXBean) {
            cpuNanos = ((com.sun.management.OperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean()).getProcessCpuTime();
        }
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

