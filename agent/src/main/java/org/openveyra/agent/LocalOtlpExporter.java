package org.openveyra.agent;

import java.io.InputStream;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Arrays;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import java.security.GeneralSecurityException;
import java.util.StringJoiner;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Explicit opt-in OTLP/HTTP JSON export. Literal loopback is the default
 * permitted destination; HTTPS external egress requires a separately approved
 * origin, Banking Mode off and a positive operator opt-in. No platform
 * credentials, proxies, redirects, retry queues or arbitrary labels.
 */
final class LocalOtlpExporter {
    private static final int MAX_SAMPLE = 4096;
    private record Metric(String name, String unit, Pattern pattern) {
        Metric(String name, String unit, String sampleKey) {
            this(name, unit, Pattern.compile("[,{]\"" + sampleKey + "\":(-?[0-9]+)(?=[,}])"));
        }
    }
    private static final List<Metric> METRICS = List.of(
            new Metric("heap.used", "By", "heapUsedBytes"),
            new Metric("heap.committed", "By", "heapCommittedBytes"),
            new Metric("heap.max", "By", "heapMaxBytes"),
            new Metric("non_heap.used", "By", "nonHeapUsedBytes"),
            new Metric("non_heap.committed", "By", "nonHeapCommittedBytes"),
            new Metric("non_heap.max", "By", "nonHeapMaxBytes"),
            new Metric("metaspace.used", "By", "metaspaceUsedBytes"),
            new Metric("metaspace.committed", "By", "metaspaceCommittedBytes"),
            new Metric("metaspace.max", "By", "metaspaceMaxBytes"),
            new Metric("direct_buffer.used", "By", "directBufferUsedBytes"),
            new Metric("direct_buffer.capacity", "By", "directBufferCapacityBytes"),
            new Metric("direct_buffer.count", "{buffer}", "directBufferCount"),
            new Metric("threads.live", "{thread}", "liveThreads"),
            new Metric("gc.collections", "{collection}", "gcCollections"),
            new Metric("gc.collection_time", "ms", "gcCollectionTimeMs"),
            new Metric("process.cpu_time", "ns", "processCpuTimeNs"),
            new Metric("uptime", "ms", "uptimeMs")
    );
    private static final Pattern TIMESTAMP = Pattern.compile("[,{]\"timestampEpochMs\":([0-9]+)(?=[,}])");

    private final URI uri;
    private final HttpClient client;

    LocalOtlpExporter(URI uri) {
        if (!validEndpoint(uri)) throw new IllegalArgumentException("OTLP requires literal loopback");
        this.uri = uri;
        this.client = baseClient().build();
    }

    private LocalOtlpExporter(URI uri, URI approvedOrigin) throws GeneralSecurityException {
        if (!approvedHttps(uri, approvedOrigin)) throw new IllegalArgumentException("OTLP origin refused");
        this.uri = uri;
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(null, null, null); // Normal JSSE trust. Never trust all certificates.
        SSLParameters parameters = tls.getDefaultSSLParameters();
        String[] protocols = Arrays.stream(parameters.getProtocols())
                .filter(p -> "TLSv1.2".equals(p) || "TLSv1.3".equals(p)).toArray(String[]::new);
        if (protocols.length == 0) throw new GeneralSecurityException("TLS 1.2+ unavailable");
        parameters.setProtocols(protocols);
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        this.client = baseClient().sslContext(tls).sslParameters(parameters).build();
    }

    private static HttpClient.Builder baseClient() {
        return HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(1))
                .proxy(ProxySelector.of(null)).followRedirects(HttpClient.Redirect.NEVER);
    }

    static LocalOtlpExporter configured(Map<String, String> env) throws GeneralSecurityException {
        String endpoint = env.get("OPENVEYRA_OTLP_ENDPOINT");
        if (endpoint == null || endpoint.isBlank()) return null;
        if (endpoint.length() > 1024) throw new IllegalArgumentException("OTLP endpoint too long");
        URI uri = URI.create(endpoint);
        if (validEndpoint(uri)) return new LocalOtlpExporter(uri);
        // Only explicit exact values enable external traffic. Missing, malformed,
        // or ambiguous policy remains fail-closed; no fallback destination.
        if (!"false".equals(env.get("OPENVEYRA_BANKING_MODE"))
                || !"true".equals(env.get("OPENVEYRA_OTLP_REMOTE_ENABLED")))
            throw new IllegalArgumentException("Remote OTLP disabled by local policy");
        String origin = env.get("OPENVEYRA_OTLP_APPROVED_ORIGIN");
        if (origin == null || origin.length() > 1024) throw new IllegalArgumentException("OTLP approval required");
        return new LocalOtlpExporter(uri, URI.create(origin));
    }

    private static boolean validHttpsAuthority(URI uri) {
        if (uri == null || !"https".equals(uri.getScheme()) || uri.getHost() == null
                || uri.getPort() < 1 || uri.getPort() > 65535 || uri.getRawUserInfo() != null
                || uri.getRawQuery() != null || uri.getRawFragment() != null) return false;
        String host = uri.getHost();
        if (host.endsWith(".") || host.contains("%")) return false;
        // Reject alternate port spellings or authority syntax; URI#getHost is
        // the exact TLS identity used by HttpClient.
        return (host + ":" + uri.getPort()).equals(uri.getRawAuthority());
    }

    static boolean approvedHttps(URI uri, URI origin) {
        return validHttpsAuthority(uri) && validHttpsAuthority(origin)
                && "/v1/metrics".equals(uri.getRawPath()) && "".equals(origin.getRawPath())
                && uri.getRawAuthority().equals(origin.getRawAuthority());
    }

    static boolean validEndpoint(URI uri) {
        return uri != null && "http".equals(uri.getScheme())
                && ("127.0.0.1".equals(uri.getHost()) || "[::1]".equals(uri.getHost()))
                && uri.getPort() >= 1 && uri.getPort() <= 65535
                && "/v1/metrics".equals(uri.getRawPath())
                && uri.getRawUserInfo() == null && uri.getRawQuery() == null && uri.getRawFragment() == null;
    }

    static String payload(String instanceId, String sample) {
        // The ID is generated once for the agent JVM, never derived from application or host names.
        if (!UUID.fromString(instanceId).toString().equals(instanceId)
                || sample == null || sample.length() > MAX_SAMPLE)
            throw new IllegalArgumentException("Invalid local telemetry sample");
        var time = TIMESTAMP.matcher(sample);
        if (!time.find()) throw new IllegalArgumentException("Missing local sample timestamp");
        long nanos = Math.multiplyExact(Long.parseLong(time.group(1)), 1_000_000L);
        if (nanos <= 0) throw new IllegalArgumentException("Invalid local sample timestamp");
        StringJoiner metrics = new StringJoiner(",", "[", "]");
        for (Metric metric : METRICS) {
            var value = metric.pattern().matcher(sample);
            if (!value.find()) continue;
            long number = Long.parseLong(value.group(1));
            if (number < 0) continue; // unavailable is not zero
            // OTLP JSON represents 64-bit integer fields with decimal strings.
            metrics.add("{\"name\":\"openveyra.jvm." + metric.name() + "\",\"unit\":\"" + metric.unit()
                    + "\",\"gauge\":{\"dataPoints\":[{\"timeUnixNano\":\"" + nanos
                    + "\",\"asInt\":\"" + number + "\"}]}}");
        }
        return "{\"resourceMetrics\":[{\"resource\":{\"attributes\":["
                + "{\"key\":\"service.name\",\"value\":{\"stringValue\":\"openveyra-jvm\"}},"
                + "{\"key\":\"service.instance.id\",\"value\":{\"stringValue\":\"" + instanceId + "\"}}]},"
                + "\"scopeMetrics\":[{\"scope\":{\"name\":\"org.openveyra.agent\"},\"metrics\":" + metrics + "}]}]}";
    }

    /** Best-effort, no operator-facing raw response, no retry or unbounded response read. */
    int publish(String id, String sample) {
        try {
            String body = payload(id, sample);
            HttpRequest request = HttpRequest.newBuilder(uri)
                    .timeout(Duration.ofSeconds(2))
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body)).build();
            var result = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
            int status = result.statusCode();
            try (InputStream ignored = result.body()) { /* response not consumed */ }
            catch (java.io.IOException ignored) { }
            return status;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return 0;
        } catch (Exception | LinkageError ignored) {
            return 0;
        }
    }
}
