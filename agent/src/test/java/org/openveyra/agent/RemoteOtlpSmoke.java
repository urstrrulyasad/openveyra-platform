package org.openveyra.agent;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import com.sun.net.httpserver.HttpsExchange;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

public final class RemoteOtlpSmoke {
    static void check(boolean ok, String text) { if (!ok) throw new AssertionError(text); }
    static void refused(Map<String,String> env) throws Exception {
        try { LocalOtlpExporter.configured(env); }
        catch (IllegalArgumentException expected) { return; }
        throw new AssertionError("Unapproved remote configuration accepted");
    }
    // Verify the local fixture is accepting HTTPS before testing the exporter.
    // Use a separate TLS context/client so the exporter cannot reuse this connection.
    private static void requireReady(String origin) throws Exception {
        var context = SSLContext.getInstance("TLS");
        context.init(null, null, null);
        var client = HttpClient.newBuilder().sslContext(context).proxy(ProxySelector.of(null))
                .followRedirects(HttpClient.Redirect.NEVER).connectTimeout(Duration.ofSeconds(5)).build();
        var request = HttpRequest.newBuilder(URI.create(origin + "/ready"))
                .timeout(Duration.ofSeconds(8)).GET().build();
        var response = client.send(request, HttpResponse.BodyHandlers.discarding());
        check(response.statusCode() == 204
                && "TLSv1.2".equals(response.sslSession().orElseThrow().getProtocol()),
                "Loopback HTTPS fixture not ready");
    }

    static void exercise(Path keys, Path trust) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(keys)) { store.load(in, "testonly".toCharArray()); }
        var kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(store, "testonly".toCharArray());
        var tls = SSLContext.getInstance("TLS");
        tls.init(kmf.getKeyManagers(), null, null);
        HttpsServer server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(tls) {
            @Override public void configure(HttpsParameters p) {
                var settings = tls.getDefaultSSLParameters();
                settings.setProtocols(new String[]{"TLSv1.2"});
                p.setSSLParameters(settings);
            }
        });
        AtomicInteger requests = new AtomicInteger(), redirected = new AtomicInteger(), proxies = new AtomicInteger(), code = new AtomicInteger(200);
        AtomicReference<String> body = new AtomicReference<>(), auth = new AtomicReference<>(), protocol = new AtomicReference<>();
        server.createContext("/v1/metrics", exchange -> {
            try {
                requests.incrementAndGet();
                body.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                auth.set(exchange.getRequestHeaders().getFirst("Authorization"));
                protocol.set(((HttpsExchange) exchange).getSSLSession().getProtocol());
                exchange.getResponseHeaders().set("Location", "/other");
                exchange.sendResponseHeaders(code.get(), -1);
            } finally { exchange.close(); }
        });
        server.createContext("/other", ex -> {
            redirected.incrementAndGet(); ex.sendResponseHeaders(204, -1); ex.close();
        });
        server.createContext("/ready", ex -> {
            try {
                boolean valid = "GET".equals(ex.getRequestMethod())
                        && "/ready".equals(ex.getRequestURI().toString())
                        && ex.getRequestHeaders().getFirst("Authorization") == null;
                ex.sendResponseHeaders(valid ? 204 : 400, -1);
            } finally { ex.close(); }
        });
        server.start();
        String[] names = {"javax.net.ssl.trustStore","javax.net.ssl.trustStorePassword","javax.net.ssl.trustStoreType"};
        Map<String,String> before = new HashMap<>();
        for (String n : names) before.put(n, System.getProperty(n));
        ProxySelector prior = ProxySelector.getDefault();
        try {
            System.setProperty(names[0], trust.toString());
            System.setProperty(names[1], "testonly");
            System.setProperty(names[2], "PKCS12");
            ProxySelector.setDefault(new ProxySelector() {
                public List<Proxy> select(URI uri) {
                    proxies.incrementAndGet();
                    return List.of(new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", 1)));
                }
                public void connectFailed(URI uri, SocketAddress address, IOException error) {}
            });
            String origin = "https://127.0.0.1:" + server.getAddress().getPort();
            String endpoint = origin + "/v1/metrics";
            var options = new HashMap<>(Map.of("OPENVEYRA_OTLP_ENDPOINT", endpoint, "OPENVEYRA_OTLP_REMOTE_ENABLED", "true",
                    "OPENVEYRA_OTLP_APPROVED_ORIGIN", origin, "OPENVEYRA_BANKING_MODE", "false"));
            check(LocalOtlpExporter.configured(Map.of()) == null, "Default egress enabled");
            for (String key : List.of("OPENVEYRA_OTLP_REMOTE_ENABLED", "OPENVEYRA_OTLP_APPROVED_ORIGIN", "OPENVEYRA_BANKING_MODE")) {
                var missing = new HashMap<>(options);
                missing.remove(key);
                refused(missing);
            }
            var bad = new HashMap<>(options);
            bad.put("OPENVEYRA_BANKING_MODE", "true"); refused(bad);
            bad = new HashMap<>(options); bad.put("OPENVEYRA_OTLP_APPROVED_ORIGIN", "https://example.invalid:4318"); refused(bad);
            for (String path : List.of("/other", "/v1/metrics?x=1", "/v1/metrics#frag")) {
                bad = new HashMap<>(options); bad.put("OPENVEYRA_OTLP_ENDPOINT", origin + path); refused(bad);
            }
            check(requests.get() == 0, "Policy checks made requests");
            requireReady(origin);
            check(requests.get() == 0 && proxies.get() == 0, "Readiness crossed metrics or proxy boundary");
            String sample = "{\"timestampEpochMs\":123,\"heapUsedBytes\":200,\"privateAccount\":999}";
            String id = UUID.randomUUID().toString();
            var exporter = LocalOtlpExporter.configured(options);
            long started = System.nanoTime();
            int status = exporter.publish(id, sample);
            check(status == 200 && requests.get() == 1, "Approved HTTPS failed: status=" + status
                    + ", observedRequests=" + requests.get() + ", elapsedMs="
                    + Duration.ofNanos(System.nanoTime() - started).toMillis());
            check("TLSv1.2".equals(protocol.get()) && auth.get() == null && body.get().contains("openveyra.jvm.heap.used")
                    && !body.get().contains("privateAccount"), "Invalid secure metrics");
            code.set(307);
            check(exporter.publish(id, sample) == 307 && redirected.get() == 0, "Redirect followed");
            int count = requests.get();
            bad = new HashMap<>(options);
            String mismatch = origin.replace("127.0.0.1", "localhost");
            bad.put("OPENVEYRA_OTLP_APPROVED_ORIGIN", mismatch);
            bad.put("OPENVEYRA_OTLP_ENDPOINT", mismatch + "/v1/metrics");
            check(LocalOtlpExporter.configured(bad).publish(id, sample) == 0, "Wrong TLS hostname accepted");
            for (String n : names) System.clearProperty(n);
            check(LocalOtlpExporter.configured(options).publish(id, sample) == 0, "Untrusted certificate accepted");
            check(requests.get() == count && proxies.get() == 0, "Rejected request reached receiver or proxy");
            System.out.println("REMOTE_OTLP_SMOKE_PASS");
        } finally {
            server.stop(0);
            ProxySelector.setDefault(prior);
            for (String n : names) {
                if (before.get(n) == null) System.clearProperty(n); else System.setProperty(n, before.get(n));
            }
        }
    }
    public static void main(String[] args) throws Exception {
        exercise(Path.of(args[0]), Path.of(args[1]));
    }
}
