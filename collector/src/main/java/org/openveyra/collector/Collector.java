package org.openveyra.collector;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.Pattern;

/** Local-only telemetry collector. Not a production multi-tenant server. */
public final class Collector implements AutoCloseable {
    private static final int MAX_BODY = 4096, MAX_INSTANCES = 64, MAX_HISTORY = 60;
    private static final long RETENTION_MS = 15 * 60_000L;
    private static final String[] NUMBERS = {
        "schemaVersion", "timestampEpochMs", "uptimeMs", "heapUsedBytes",
        "heapCommittedBytes", "heapMaxBytes", "liveThreads", "gcCollections",
        "gcCollectionTimeMs", "processCpuTimeNs"
    };
    static final String[] MEMORY_FIELDS = {"nonHeapUsedBytes", "nonHeapCommittedBytes", "nonHeapMaxBytes",
        "metaspaceUsedBytes", "metaspaceCommittedBytes", "metaspaceMaxBytes",
        "directBufferUsedBytes", "directBufferCapacityBytes", "directBufferCount"};
    static final String[] HIKARI_FIELDS = {"hikariPools", "hikariActive", "hikariIdle", "hikariWaiting"};

    // Versions 5..8 extend 1..4 with a complete, fixed set of connection gauges.
    static long baseSchema(long version) {
        if (version < 1 || version > 8) throw new IllegalArgumentException("Unknown telemetry schema");
        return version > 4 ? version - 4 : version;
    }

    static void validateGauge(String key, long value) {
        if (key.equals("hikariPools") ? value < 1 || value > 64 : value < 0 || value > 1_000_000)
            throw new IllegalArgumentException("Invalid pool gauge");
    }

    private static final String[] OP_PREFIXES = {"http", "jdbc", "pool", "kafkaPublish", "kafkaConsume"};
    private static final String[] OP_SUFFIXES = {"Count", "Errors", "TotalMicros", "MaxMicros",
        "Le1ms", "Le10ms", "Le100ms", "Le1000ms", "Over1000ms"};
    private static final long MAX_SAFE = 9_007_199_254_740_991L;
    private static final Pattern KEY_VALUE = Pattern.compile(
        "\\s*\"([A-Za-z][A-Za-z0-9]*)\"\\s*:\\s*(\"[0-9a-f-]{36}\"|-?(?:0|[1-9][0-9]*))\\s*");
    private final HttpServer server;
    private final ThreadPoolExecutor pool;
    private final String ingestToken, readToken;
    private final Map<String, ArrayDeque<Sample>> instances = new LinkedHashMap<>();
    private long windowSecond;
    private int windowCount;

    record Sample(String id, long receivedAt, Map<String, Long> values) {
        String json() {
            StringBuilder out = new StringBuilder("{\"instanceId\":\"").append(id)
                .append("\",\"receivedAtEpochMs\":").append(receivedAt);
            for (String key : NUMBERS) out.append(",\"").append(key).append("\":").append(values.get(key));
            long version = baseSchema(values.get("schemaVersion"));
            if (version == 3 || version == 4) {
                for (String key : MEMORY_FIELDS) out.append(",\"").append(key).append("\":").append(values.get(key));
            }
            if (version == 2 || version == 4) {
                for (String prefix : OP_PREFIXES)
                    for (String suffix : OP_SUFFIXES) {
                        String key = prefix + suffix;
                        out.append(",\"").append(key).append("\":").append(values.get(key));
                    }
            }
            if (values.get("schemaVersion") > 4) {
                for (String key : HIKARI_FIELDS) out.append(",\"").append(key).append("\":").append(values.get(key));
            }
            return out.append('}').toString();
        }
    }

    public Collector(int port, String ingestToken, String readToken) throws IOException {
        if (!validToken(ingestToken) || !validToken(readToken) || ingestToken.equals(readToken))
            throw new IllegalArgumentException("Use separate ingest/read tokens of 16–128 printable non-space ASCII characters");
        this.ingestToken = ingestToken;
        this.readToken = readToken;
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 32);
        pool = new ThreadPoolExecutor(4, 4, 0, TimeUnit.SECONDS, new ArrayBlockingQueue<>(32),
            new ThreadPoolExecutor.AbortPolicy());
        server.setExecutor(pool);
        server.createContext("/", this::route);
    }

    static boolean validToken(String s) {
        return s != null && s.length() >= 16 && s.length() <= 128 &&
            s.chars().allMatch(c -> c >= 33 && c <= 126);
    }
    public void start() { server.start(); }
    public int port() { return server.getAddress().getPort(); }
    @Override public void close() { server.stop(0); pool.shutdownNow(); }

    private void route(HttpExchange x) throws IOException {
        try {
            x.getResponseHeaders().set("Cache-Control", "no-store");
            x.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
            x.getResponseHeaders().set("X-Frame-Options", "DENY");
            x.getResponseHeaders().set("Referrer-Policy", "no-referrer");
            x.getResponseHeaders().set("Content-Security-Policy",
                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'");
            String host = x.getRequestHeaders().getFirst("Host");
            if (!Objects.equals(host, "127.0.0.1:" + port()) &&
                !Objects.equals(host, "localhost:" + port())) {
                reply(x, 403, "{\"error\":\"invalid host\"}"); return;
            }
            String origin = x.getRequestHeaders().getFirst("Origin");
            if (origin != null && !origin.equals("http://127.0.0.1:" + port()) &&
                    !origin.equals("http://localhost:" + port())) {
                reply(x, 403, "{\"error\":\"invalid origin\"}"); return;
            }
            String path = x.getRequestURI().getRawPath(), method = x.getRequestMethod();
            if (x.getRequestURI().getRawQuery() != null) { reply(x, 400, "{\"error\":\"query not supported\"}"); return; }
            if (path.equals("/api/v1/metrics")) {
                if (!method.equals("POST")) { methodNotAllowed(x, "POST"); return; }
                if (!authorized(x, ingestToken)) return;
                ingest(x); return;
            }
            if (path.equals("/api/v1/metrics/prometheus")) {
                if (!method.equals("GET")) { methodNotAllowed(x, "GET"); return; }
                if (!authorized(x, readToken)) return;
                send(x, 200, FleetPrometheus.MEDIA_TYPE, prometheus().getBytes(StandardCharsets.UTF_8));
                return;
            }
            if (path.equals("/api/v1/instances")) {
                if (!method.equals("GET")) { methodNotAllowed(x, "GET"); return; }
                if (!authorized(x, readToken)) return;
                reply(x, 200, snapshot()); return;
            }
            if (!method.equals("GET")) { methodNotAllowed(x, "GET"); return; }
            switch (path) {
                case "/health" -> reply(x, 200, "{\"status\":\"UP\"}");
                case "/" -> resource(x, "index.html", "text/html; charset=utf-8");
                case "/app.js" -> resource(x, "app.js", "application/javascript; charset=utf-8");
                case "/style.css" -> resource(x, "style.css", "text/css; charset=utf-8");
                default -> reply(x, 404, "{\"error\":\"not found\"}");
            }
        } finally { x.close(); }
    }
    private boolean authorized(HttpExchange x, String token) throws IOException {
        String supplied = x.getRequestHeaders().getFirst("Authorization");
        if (supplied == null || !MessageDigest.isEqual(
            ("Bearer " + token).getBytes(StandardCharsets.UTF_8),
            supplied.getBytes(StandardCharsets.UTF_8))) {
            x.getResponseHeaders().set("WWW-Authenticate", "Bearer");
            reply(x, 401, "{\"error\":\"unauthorized\"}"); return false;
        }
        return true;
    }
    private void ingest(HttpExchange x) throws IOException {
        String type = x.getRequestHeaders().getFirst("Content-Type");
        if (type == null || !type.split(";", 2)[0].trim().equalsIgnoreCase("application/json")) {
            reply(x, 415, "{\"error\":\"application/json required\"}"); return;
        }
        if (!allowRequest()) { reply(x, 429, "{\"error\":\"rate limit\"}"); return; }
        byte[] bytes = x.getRequestBody().readNBytes(MAX_BODY + 1);
        if (bytes.length > MAX_BODY) { reply(x, 413, "{\"error\":\"payload too large\"}"); return; }
        try {
            Sample s = parse(new String(bytes, StandardCharsets.UTF_8), System.currentTimeMillis());
            if (!save(s)) { reply(x, 429, "{\"error\":\"instance capacity reached\"}"); return; }
            x.sendResponseHeaders(204, -1);
        } catch (IllegalArgumentException ex) { reply(x, 400, "{\"error\":\"invalid telemetry schema\"}"); }
    }
    private synchronized boolean allowRequest() {
        long now = System.nanoTime() / 1_000_000_000L;
        if (now != windowSecond) { windowSecond = now; windowCount = 0; }
        return ++windowCount <= 200;
    }
    static Sample parse(String json, long now) {
        String text = json.strip();
        if (!text.startsWith("{") || !text.endsWith("}")) throw new IllegalArgumentException();
        Map<String, String> fields = new HashMap<>();
        for (String part : text.substring(1, text.length() - 1).split(",", -1)) {
            var m = KEY_VALUE.matcher(part);
            if (!m.matches() || fields.putIfAbsent(m.group(1), m.group(2)) != null)
                throw new IllegalArgumentException();
        }

        String quoted = fields.get("instanceId");
        if (quoted == null || !quoted.startsWith("\"")) throw new IllegalArgumentException();
        String id = quoted.substring(1, quoted.length() - 1);
        if (!UUID.fromString(id).toString().equals(id)) throw new IllegalArgumentException();
        Map<String, Long> values = new HashMap<>();
        for (String key : NUMBERS) {
            String value = fields.get(key);
            if (value == null) throw new IllegalArgumentException();
            long n = Long.parseLong(value);
            long min = key.equals("heapMaxBytes") || key.equals("processCpuTimeNs") ? -1 : 0;
            if (n < min) throw new IllegalArgumentException();
            values.put(key, n);
        }
        long version = baseSchema(values.get("schemaVersion"));
        if (values.get("timestampEpochMs") <= 0 ||
                values.get("heapUsedBytes") > values.get("heapCommittedBytes") ||
                (values.get("heapMaxBytes") >= 0 && values.get("heapCommittedBytes") > values.get("heapMaxBytes")))
            throw new IllegalArgumentException();
        int expected = NUMBERS.length + 1;
        if (version == 3 || version == 4) {
            expected += MEMORY_FIELDS.length;
            for (String key : MEMORY_FIELDS) {
                String value = fields.get(key);
                if (value == null) throw new IllegalArgumentException();
                long number = Long.parseLong(value);
                if (number < -1 || number > MAX_SAFE) throw new IllegalArgumentException();
                values.put(key, number);
            }
            for (String prefix : new String[]{"nonHeap", "metaspace"}) {
                long used = values.get(prefix + "UsedBytes"), committed = values.get(prefix + "CommittedBytes"),
                        max = values.get(prefix + "MaxBytes");
                if (used == -1 ? committed != -1 || max != -1 :
                        committed < used || (max >= 0 && max < committed)) throw new IllegalArgumentException();
            }
        }
        if (version == 2 || version == 4) {
            expected += OP_PREFIXES.length * OP_SUFFIXES.length;
            for (String prefix : OP_PREFIXES) {
                for (String suffix : OP_SUFFIXES) {
                    String key = prefix + suffix;
                    String value = fields.get(key);
                    if (value == null) throw new IllegalArgumentException();
                    long number = Long.parseLong(value);
                    if (number < 0 || number > MAX_SAFE) throw new IllegalArgumentException();
                    values.put(key, number);
                }
                long count = values.get(prefix + "Count");
                long errors = values.get(prefix + "Errors");
                long total = values.get(prefix + "TotalMicros");
                long max = values.get(prefix + "MaxMicros");
                if (errors > count || max > total || max > 86_400_000_000L
                        || (count == 0 && total != 0)) throw new IllegalArgumentException();
                long remaining = count;
                for (int i = 4; i < OP_SUFFIXES.length; i++) {
                    long bucket = values.get(prefix + OP_SUFFIXES[i]);
                    if (bucket > remaining) throw new IllegalArgumentException();
                    remaining -= bucket;
                }
                if (remaining != 0) throw new IllegalArgumentException();
            }
        }
        if (values.get("schemaVersion") > 4) {
            expected += HIKARI_FIELDS.length;
            for (String key : HIKARI_FIELDS) {
                String value = fields.get(key);
                if (value == null) throw new IllegalArgumentException();
                long number = Long.parseLong(value);
                validateGauge(key, number);
                values.put(key, number);
            }
        }
        if (fields.size() != expected) throw new IllegalArgumentException();
        return new Sample(id, now, Map.copyOf(values));
    }
    private void expire(long now) {
        instances.values().removeIf(q -> {
            while (!q.isEmpty() && now - q.peekFirst().receivedAt() > RETENTION_MS) q.removeFirst();
            return q.isEmpty();
        });
    }
    private synchronized boolean save(Sample s) {
        expire(s.receivedAt());
        var q = instances.get(s.id());
        if (q == null) {
            if (instances.size() >= MAX_INSTANCES) return false;
            q = new ArrayDeque<>();
            instances.put(s.id(), q);
        }
        if (q.size() == MAX_HISTORY) q.removeFirst();
        q.addLast(s);
        return true;
    }
    private synchronized String prometheus() {
        expire(System.currentTimeMillis());
        FleetPrometheus aggregate = new FleetPrometheus();
        for (var history : instances.values()) {
            var v = history.getLast().values();
            aggregate.add(v.get("heapUsedBytes"), v.get("heapCommittedBytes"), v.get("heapMaxBytes"),
                    v.get("liveThreads"), v.get("gcCollections"), v.get("gcCollectionTimeMs"),
                    v.get("processCpuTimeNs"));
            aggregate.addMemory(v);
            if (v.get("schemaVersion") > 4) aggregate.addHikari(v);
        }
        return aggregate.render();
    }

    private synchronized String snapshot() {
        expire(System.currentTimeMillis());
        StringJoiner result = new StringJoiner(",", "{\"instances\":[", "]}");
        for (var q : instances.values()) {
            StringJoiner history = new StringJoiner(",", "[", "]");
            for (Sample s : q) history.add(s.json());
            result.add("{\"latest\":" + q.peekLast().json() + ",\"history\":" + history + "}");
        }
        return result.toString();
    }
    private static void methodNotAllowed(HttpExchange x, String allowed) throws IOException {
        x.getResponseHeaders().set("Allow", allowed);
        reply(x, 405, "{\"error\":\"method not allowed\"}");
    }
    private static void reply(HttpExchange x, int status, String json) throws IOException {
        send(x, status, "application/json; charset=utf-8", json.getBytes(StandardCharsets.UTF_8));
    }
    private static void send(HttpExchange x, int status, String type, byte[] body) throws IOException {
        x.getResponseHeaders().set("Content-Type", type);
        x.sendResponseHeaders(status, body.length);
        x.getResponseBody().write(body);
    }
    private static void resource(HttpExchange x, String name, String type) throws IOException {
        try (InputStream in = Collector.class.getResourceAsStream("/web/" + name)) {
            if (in == null) reply(x, 404, "{\"error\":\"resource not found\"}");
            else send(x, 200, type, in.readAllBytes());
        }
    }
    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(System.getenv().getOrDefault("OPENVEYRA_PORT", "8080"));
        Collector c = new Collector(port, System.getenv("OPENVEYRA_INGEST_TOKEN"), System.getenv("OPENVEYRA_READ_TOKEN"));
        Runtime.getRuntime().addShutdownHook(new Thread(c::close));
        c.start();
        System.out.println("OpenVeyra local collector listening on http://127.0.0.1:" + c.port());
    }
}


/** Fixed-cardinality, label-free metrics shared by local and persistent collectors. */
final class FleetPrometheus {
    static final String MEDIA_TYPE = "text/plain; version=0.0.4; charset=utf-8";
    private long instances, knownHeapMax, knownCpu;
    private java.math.BigInteger used = java.math.BigInteger.ZERO;
    private java.math.BigInteger committed = java.math.BigInteger.ZERO;
    private java.math.BigInteger max = java.math.BigInteger.ZERO;
    private java.math.BigInteger threads = java.math.BigInteger.ZERO;
    private java.math.BigInteger gcCount = java.math.BigInteger.ZERO;
    private java.math.BigInteger gcMs = java.math.BigInteger.ZERO;
    private java.math.BigInteger cpuNs = java.math.BigInteger.ZERO;

    private static final String[] MEMORY_METRICS = {"non_heap_used_bytes", "non_heap_committed_bytes",
        "non_heap_max_bytes", "metaspace_used_bytes", "metaspace_committed_bytes", "metaspace_max_bytes",
        "direct_buffer_used_bytes", "direct_buffer_capacity_bytes", "direct_buffer_count"};
    private final java.math.BigInteger[] memoryTotals = new java.math.BigInteger[MEMORY_METRICS.length];
    private final long[] memoryReporting = new long[MEMORY_METRICS.length];

    private static final String[] HIKARI_METRICS = {"hikari_pools", "hikari_active_connections",
            "hikari_idle_connections", "hikari_waiting_threads"};
    private final long[] hikari = new long[HIKARI_METRICS.length];
    private long reportingHikari;

    void addHikari(Map<String,Long> values) {
        for (String key : Collector.HIKARI_FIELDS) Collector.validateGauge(key, values.getOrDefault(key, -1L));
        for (int i = 0; i < hikari.length; i++)
            hikari[i] = Math.addExact(hikari[i], values.get(Collector.HIKARI_FIELDS[i]));
        reportingHikari++;
    }

    void addMemory(Map<String, Long> values) {
        for (int i = 0; i < Collector.MEMORY_FIELDS.length; i++) {
            Long value = values.get(Collector.MEMORY_FIELDS[i]);
            if (value == null || value == -1) continue;
            if (value < 0 || value > 9_007_199_254_740_991L)
                throw new IllegalArgumentException("Invalid memory metric");
            if (memoryTotals[i] == null) memoryTotals[i] = java.math.BigInteger.ZERO;
            memoryTotals[i] = memoryTotals[i].add(java.math.BigInteger.valueOf(value));
            memoryReporting[i]++;
        }
    }

    void add(long heapUsed, long heapCommitted, long heapMax, long liveThreads,
             long gcCollections, long gcMillis, long processCpuNs) {
        if (heapUsed < 0 || heapCommitted < heapUsed || heapMax < -1
                || (heapMax >= 0 && heapMax < heapCommitted)
                || liveThreads < 0 || gcCollections < 0 || gcMillis < 0 || processCpuNs < -1)
            throw new IllegalArgumentException("Invalid fleet sample");
        instances++;
        used = used.add(java.math.BigInteger.valueOf(heapUsed));
        committed = committed.add(java.math.BigInteger.valueOf(heapCommitted));
        threads = threads.add(java.math.BigInteger.valueOf(liveThreads));
        gcCount = gcCount.add(java.math.BigInteger.valueOf(gcCollections));
        gcMs = gcMs.add(java.math.BigInteger.valueOf(gcMillis));
        if (heapMax >= 0) {
            knownHeapMax++;
            max = max.add(java.math.BigInteger.valueOf(heapMax));
        }
        if (processCpuNs >= 0) {
            knownCpu++;
            cpuNs = cpuNs.add(java.math.BigInteger.valueOf(processCpuNs));
        }
    }

    String render() {
        StringBuilder out = new StringBuilder(2048);
        metric(out, "instances", instances);
        metric(out, "hikari_reporting_instances", reportingHikari);
        if (reportingHikari > 0)
            for (int i = 0; i < hikari.length; i++) metric(out, HIKARI_METRICS[i], hikari[i]);
        metric(out, "heap_used_bytes", used);
        metric(out, "heap_committed_bytes", committed);
        metric(out, "heap_max_known_bytes", max);
        metric(out, "heap_max_reporting_instances", knownHeapMax);
        metric(out, "live_threads", threads);
        // These are gauges, not counters: fleet membership can change and JVMs restart.
        metric(out, "gc_collections", gcCount);
        metric(out, "gc_collection_seconds", new java.math.BigDecimal(gcMs).movePointLeft(3).toPlainString());
        metric(out, "process_cpu_known_seconds", new java.math.BigDecimal(cpuNs).movePointLeft(9).toPlainString());
        metric(out, "process_cpu_reporting_instances", knownCpu);
        for (int i = 0; i < MEMORY_METRICS.length; i++) {
            metric(out, MEMORY_METRICS[i], memoryTotals[i] == null ? java.math.BigInteger.ZERO : memoryTotals[i]);
            metric(out, MEMORY_METRICS[i] + "_reporting_instances", memoryReporting[i]);
        }
        return out.toString();
    }

    private static void metric(StringBuilder out, String name, Object value) {
        String key = "openveyra_fleet_" + name;
        out.append("# TYPE ").append(key).append(" gauge\n")
            .append(key).append(' ').append(value).append('\n');
    }
}
