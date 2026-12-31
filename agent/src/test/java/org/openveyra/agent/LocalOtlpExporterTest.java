package org.openveyra.agent;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.net.URI;
import java.io.IOException;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class LocalOtlpExporterTest {
    @Test
    void emitsOnlyAllowlistedOtlpJsonToLoopbackWithoutCredentialsOrRedirects() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        var body = new AtomicReference<String>();
        var auth = new AtomicReference<String>();
        var contentType = new AtomicReference<String>();
        var mode = new AtomicInteger(200);
        var redirectCalls = new AtomicInteger();
        var proxyCalls = new AtomicInteger();
        server.createContext("/v1/metrics", ex -> {
            body.set(new String(ex.getRequestBody().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8));
            auth.set(ex.getRequestHeaders().getFirst("Authorization"));
            contentType.set(ex.getRequestHeaders().getFirst("Content-Type"));
            ex.getResponseHeaders().set("Location", "/redirect");
            ex.sendResponseHeaders(mode.get(), -1);
            ex.close();
        });
        server.createContext("/redirect", ex -> {
            redirectCalls.incrementAndGet();
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        server.start();
        ProxySelector prior = ProxySelector.getDefault();
        try {
            ProxySelector.setDefault(new ProxySelector() {
                public List<Proxy> select(URI u) {
                    proxyCalls.incrementAndGet();
                    return List.of(new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", 1)));
                }
                public void connectFailed(URI u, SocketAddress a, IOException e) {}
            });
            var exporter = new LocalOtlpExporter(URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/v1/metrics"));
            String id = UUID.randomUUID().toString();
            String sample = "{\"timestampEpochMs\":123,\"heapUsedBytes\":200,\"heapMaxBytes\":-1,"
                    + "\"nonHeapUsedBytes\":300,\"directBufferCount\":2,\"privateAccountNumber\":99999}";
            assertEquals(200, exporter.publish(id, sample));
            assertEquals("application/json", contentType.get());
            assertNull(auth.get());
            assertTrue(body.get().contains("\"resourceMetrics\""));
            assertTrue(body.get().contains("\"service.instance.id\""));
            assertTrue(body.get().contains(id));
            assertTrue(body.get().contains("\"timeUnixNano\":\"123000000\""));
            assertTrue(body.get().contains("\"asInt\":\"200\""));
            assertTrue(body.get().contains("openveyra.jvm.non_heap.used"));
            assertFalse(body.get().contains("openveyra.jvm.heap.max"));
            assertFalse(body.get().contains("privateAccountNumber"));
            assertFalse(body.get().contains("99999"));
            mode.set(302);
            assertEquals(302, exporter.publish(id, sample));
            assertEquals(0, redirectCalls.get());
            assertEquals(0, proxyCalls.get());
            server.stop(0);
            assertEquals(0, exporter.publish(id, sample));
        } finally {
            ProxySelector.setDefault(prior);
            server.stop(0);
        }
    }

    @Test
    void refusesExternalArbitraryOrAmbiguousEndpoints() {
        for (String uri : List.of("https://example.com/v1/metrics", "http://localhost:4318/v1/metrics",
                "http://127.0.0.1:4318/admin", "http://127.0.0.1:4318/v1/metrics?secret=1",
                "http://user@127.0.0.1:4318/v1/metrics", "http://127.0.0.1/v1/metrics",
                "http://127.0.0.1:99999/v1/metrics"))
            assertThrows(IllegalArgumentException.class, () -> new LocalOtlpExporter(URI.create(uri)), uri);
        assertTrue(LocalOtlpExporter.validEndpoint(URI.create("http://[::1]:4318/v1/metrics")));
    }
}
