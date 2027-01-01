package org.openveyra.agent;

import javax.net.ssl.HttpsURLConnection;
import javax.management.ObjectName;
import javax.management.openmbean.CompositeData;
import javax.net.ssl.SSLContext;
import java.io.OutputStream;
import java.lang.instrument.Instrumentation;
import java.lang.management.GarbageCollectorMXBean;
import java.lang.management.BufferPoolMXBean;
import java.lang.management.MemoryPoolMXBean;
import java.lang.management.MemoryType;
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
import java.util.concurrent.atomic.AtomicReference;

/**
 * Dependency-free Java 8/11-compatible telemetry agent emitting OpenVeyra v1-v4 JSON samples.
 * Fails open on configuration or transport errors; never logs tokens, URLs, or payloads.
 */
public final class Java8TelemetryAgent {
    /** One coherent snapshot, also available to Java 8/11 monitoring clients. */
    public static final class Health {
        private final long sentCount, failureCount, lastSuccessEpochMs;
        private final int lastStatusCode;

        private Health(long sentCount, long failureCount, int lastStatusCode, long lastSuccessEpochMs) {
            this.sentCount = sentCount;
            this.failureCount = failureCount;
            this.lastStatusCode = lastStatusCode;
            this.lastSuccessEpochMs = lastSuccessEpochMs;
        }

        public long sentCount() { return sentCount; }
        public long failureCount() { return failureCount; }
        public int lastStatusCode() { return lastStatusCode; }
        public long lastSuccessEpochMs() { return lastSuccessEpochMs; }
    }

    private static final AtomicReference<Health> HEALTH =
            new AtomicReference<Health>(new Health(0, 0, 0, 0));

    private Java8TelemetryAgent() {}

    public static Health health() { return HEALTH.get(); }
    public static long sentCount() { return health().sentCount(); }
    public static long failureCount() { return health().failureCount(); }
    public static int lastStatusCode() { return health().lastStatusCode(); }
    public static long lastSuccessEpochMs() { return health().lastSuccessEpochMs(); }

    static void recordOutcome(final int status, final long nowMs) {
        final boolean success = status >= 200 && status < 300;
        HEALTH.updateAndGet(previous -> new Health(
                previous.sentCount() + (success ? 1 : 0),
                previous.failureCount() + (success ? 0 : 1),
                status, success ? Math.max(previous.lastSuccessEpochMs(), nowMs) : previous.lastSuccessEpochMs()));
    }

    static void resetCountersForTest() {
        HEALTH.set(new Health(0, 0, 0, 0));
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
        // Preserve strict v1 defaults and the modern opt-in schema selection.
        String operations = operationMetrics(), memory = memoryPoolMetrics();
        int schemaVersion = memory.isEmpty() ? (operations.isEmpty() ? 1 : 2) : (operations.isEmpty() ? 3 : 4);
        return "{\"schemaVersion\":" + schemaVersion + ",\"instanceId\":\"" + id +
                "\",\"timestampEpochMs\":" + System.currentTimeMillis() +
                ",\"uptimeMs\":" + runtime.getUptime() +
                ",\"heapUsedBytes\":" + heap.getUsed() +
                ",\"heapCommittedBytes\":" + heap.getCommitted() +
                ",\"heapMaxBytes\":" + heap.getMax() +
                ",\"liveThreads\":" + threads.getThreadCount() +
                ",\"gcCollections\":" + gcCount +
                ",\"gcCollectionTimeMs\":" + gcMillis +
                ",\"processCpuTimeNs\":" + cpuNanos + memory + operations + "}";
    }

    static String memoryPoolMetrics() {
        try {
            if (!Boolean.getBoolean("openveyra.observe.memory.enabled")) return "";
            MemoryUsage nonHeap = ManagementFactory.getMemoryMXBean().getNonHeapMemoryUsage();
            MemoryUsage metaspace = null;
            for (MemoryPoolMXBean pool : ManagementFactory.getMemoryPoolMXBeans()) {
                if ("Metaspace".equals(pool.getName()) && pool.getType() == MemoryType.NON_HEAP) {
                    metaspace = pool.getUsage();
                    break;
                }
            }
            long directUsed = -1, directCapacity = -1, directCount = -1;
            for (BufferPoolMXBean pool : ManagementFactory.getPlatformMXBeans(BufferPoolMXBean.class)) {
                if ("direct".equals(pool.getName())) {
                    directUsed = boundedMetric(pool.getMemoryUsed());
                    directCapacity = boundedMetric(pool.getTotalCapacity());
                    directCount = boundedMetric(pool.getCount());
                    break;
                }
            }
            return memoryUsage("nonHeap", nonHeap) + memoryUsage("metaspace", metaspace)
                    + ",\"directBufferUsedBytes\":" + directUsed
                    + ",\"directBufferCapacityBytes\":" + directCapacity
                    + ",\"directBufferCount\":" + directCount;
        } catch (Exception | LinkageError ignored) {
            return "";
        }
    }

    private static String memoryUsage(String prefix, MemoryUsage usage) {
        long used = usage == null ? -1 : boundedMetric(usage.getUsed());
        long committed = usage == null ? -1 : boundedMetric(usage.getCommitted());
        long max = usage == null ? -1 : boundedMetric(usage.getMax());
        if (used < 0 || committed < used) { used = -1; committed = -1; max = -1; }
        if (max >= 0 && max < committed) max = -1;
        return ",\"" + prefix + "UsedBytes\":" + used
                + ",\"" + prefix + "CommittedBytes\":" + committed
                + ",\"" + prefix + "MaxBytes\":" + max;
    }

    private static long boundedMetric(long value) {
        return value >= 0 && value <= 9_007_199_254_740_991L ? value : -1;
    }

    // Same exact numeric MBean contract as the modern agent. The legacy
    // application must opt in and supply the compatible local MBean itself.
    static String operationMetrics() {
        try {
            if (!Boolean.getBoolean("openveyra.observe.enabled")) return "";
            javax.management.MBeanServer server = ManagementFactory.getPlatformMBeanServer();
            ObjectName name = new ObjectName("org.openveyra.observe:type=Runtime");
            if (!server.isRegistered(name)) return "";
            Object attribute = server.getAttribute(name, "Snapshot");
            if (!(attribute instanceof CompositeData)) return "";
            CompositeData data = (CompositeData) attribute;
            String[] prefixes = {"http", "jdbc", "pool", "kafkaPublish", "kafkaConsume"};
            String[] suffixes = {"Count", "Errors", "TotalMicros", "MaxMicros",
                    "Le1ms", "Le10ms", "Le100ms", "Le1000ms", "Over1000ms"};
            if (data.getCompositeType().keySet().size() != prefixes.length * suffixes.length) return "";
            StringBuilder result = new StringBuilder();
            for (String prefix : prefixes) {
                for (String suffix : suffixes) {
                    String key = prefix + suffix;
                    Object raw = data.get(key);
                    if (!(raw instanceof Long)) return "";
                    long n = ((Long) raw).longValue();
                    if (n < 0 || n > 9_007_199_254_740_991L) return "";
                    result.append(",\"").append(key).append("\":").append(n);
                }
            }
            return result.toString();
        } catch (Exception | LinkageError ignored) {
            return "";
        }
    }
}
