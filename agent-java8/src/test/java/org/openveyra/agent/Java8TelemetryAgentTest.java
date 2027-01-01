package org.openveyra.agent;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class Java8TelemetryAgentTest {
    @Test
    void optionalMetricsAndCoherentHealth() throws Exception {
        LegacyOptionalMetricsSmoke.exercise();
    }

    @Test
    void validatesLoopbackAndHttpsEndpoints() {
        assertTrue(Java8TelemetryAgent.validEndpoint(URI.create("https://collector.example/api/v1/metrics")));
        assertTrue(Java8TelemetryAgent.validEndpoint(URI.create("http://127.0.0.1:8080/api/v1/metrics")));
        assertTrue(Java8TelemetryAgent.validEndpoint(URI.create("http://[::1]:8080/api/v1/metrics")));
        assertFalse(Java8TelemetryAgent.validEndpoint(URI.create("http://evil.example/api/v1/metrics")));
        assertFalse(Java8TelemetryAgent.validEndpoint(URI.create("https://user:pass@collector.example/m")));
        assertFalse(Java8TelemetryAgent.validEndpoint(URI.create("https://collector.example/m?x=1")));
    }

    @Test
    void parsesIntervalBounds() {
        assertEquals(10, Java8TelemetryAgent.parseInterval(null));
        assertEquals(1, Java8TelemetryAgent.parseInterval("1"));
        assertEquals(300, Java8TelemetryAgent.parseInterval("300"));
        assertThrows(IllegalArgumentException.class, () -> Java8TelemetryAgent.parseInterval("0"));
        assertThrows(IllegalArgumentException.class, () -> Java8TelemetryAgent.parseInterval("301"));
    }

    @Test
    void sendsAuthenticatedV1SampleAndTracksCounters() throws Exception {
        Java8TelemetryAgent.resetCountersForTest();
        final AtomicReference<String> receivedBody = new AtomicReference<String>();
        final AtomicReference<String> receivedAuth = new AtomicReference<String>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/metrics", new HttpHandler() {
            @Override
            public void handle(HttpExchange ex) throws IOException {
                receivedAuth.set(ex.getRequestHeaders().getFirst("Authorization"));
                InputStream in = ex.getRequestBody();
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[1024];
                int n;
                while ((n = in.read(buf)) != -1) {
                    out.write(buf, 0, n);
                }
                receivedBody.set(new String(out.toByteArray(), StandardCharsets.UTF_8));
                ex.sendResponseHeaders(204, -1);
                ex.close();
            }
        });
        server.start();
        final ProxySelector previous = ProxySelector.getDefault();
        final AtomicInteger proxyRequests = new AtomicInteger();
        try {
            ProxySelector.setDefault(new ProxySelector() {
                @Override public List<Proxy> select(URI uri) {
                    proxyRequests.incrementAndGet();
                    return Collections.singletonList(new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", 1)));
                }
                @Override public void connectFailed(URI uri, SocketAddress address, IOException error) {}
            });
            String id = UUID.randomUUID().toString();
            String payload = Java8TelemetryAgent.sample(id);
            int code = Java8TelemetryAgent.sendOnce(
                    URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/metrics"),
                    "synthetic-j8-token",
                    payload);
            assertEquals(204, code);
            assertEquals("Bearer synthetic-j8-token", receivedAuth.get());
            assertTrue(receivedBody.get().contains("\"schemaVersion\":1"));
            assertTrue(receivedBody.get().contains("\"instanceId\":\"" + id + "\""));
            assertFalse(receivedBody.get().contains("synthetic-j8-token"));
            assertEquals(1L, Java8TelemetryAgent.sentCount());
            assertEquals(0L, Java8TelemetryAgent.failureCount());
            assertTrue(Java8TelemetryAgent.lastSuccessEpochMs() > 0);
            assertEquals(0, proxyRequests.get());
        } finally {
            ProxySelector.setDefault(previous);
            server.stop(0);
        }
    }
}
