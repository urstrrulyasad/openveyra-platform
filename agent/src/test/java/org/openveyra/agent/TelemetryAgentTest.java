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

class TelemetryAgentTest {
    @Test
    void accountsForSuccessFailureAndRedirectWithoutProxyOrTokenDisclosure() throws Exception {
        var initial = TelemetryAgent.health();
        AtomicInteger status = new AtomicInteger(204);
        AtomicInteger redirected = new AtomicInteger();
        AtomicInteger proxyRequests = new AtomicInteger();
        AtomicReference<String> receivedAuthorization = new AtomicReference<>();
        AtomicReference<String> receivedBody = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/metrics", ex -> {
            receivedAuthorization.set(ex.getRequestHeaders().getFirst("Authorization"));
            receivedBody.set(new String(ex.getRequestBody().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8));
            ex.getResponseHeaders().set("Location", "/redirect");
            ex.sendResponseHeaders(status.get(), -1);
            ex.close();
        });
        server.createContext("/redirect", ex -> {
            redirected.incrementAndGet();
            ex.sendResponseHeaders(204, -1);
            ex.close();
        });
        server.start();
        ProxySelector previous = ProxySelector.getDefault();
        URI uri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/metrics");
        try {
            ProxySelector.setDefault(new ProxySelector() {
                public List<Proxy> select(URI url) {
                    proxyRequests.incrementAndGet();
                    return List.of(new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", 1)));
                }
                public void connectFailed(URI url, SocketAddress address, IOException error) {}
            });
            var client = TelemetryAgent.newClient(uri);
            String token = "synthetic-test-only";
            String payload = TelemetryAgent.sample(UUID.randomUUID().toString());
            assertEquals(204, TelemetryAgent.sendOnce(client, uri, token, payload));
            var success = TelemetryAgent.health();
            assertEquals(initial.sentCount() + 1, success.sentCount());
            assertEquals(initial.failureCount(), success.failureCount());
            assertEquals(204, success.lastStatusCode());
            assertTrue(success.lastSuccessEpochMs() > 0);
            assertEquals("Bearer " + token, receivedAuthorization.get());
            assertFalse(receivedBody.get().contains(token));

            status.set(401);
            assertEquals(401, TelemetryAgent.sendOnce(client, uri, token, payload));
            status.set(302);
            assertEquals(302, TelemetryAgent.sendOnce(client, uri, token, payload));
            assertEquals(0, redirected.get());
            assertEquals(0, proxyRequests.get());
            var rejected = TelemetryAgent.health();
            assertEquals(success.sentCount(), rejected.sentCount());
            assertEquals(success.failureCount() + 2, rejected.failureCount());
            assertEquals(302, rejected.lastStatusCode());
            assertEquals(success.lastSuccessEpochMs(), rejected.lastSuccessEpochMs());

            server.stop(0);
            assertEquals(0, TelemetryAgent.sendOnce(client, uri, token, payload));
            var offline = TelemetryAgent.health();
            assertEquals(rejected.failureCount() + 1, offline.failureCount());
            assertEquals(0, offline.lastStatusCode());
            assertEquals(success.lastSuccessEpochMs(), offline.lastSuccessEpochMs());
        } finally {
            ProxySelector.setDefault(previous);
            server.stop(0);
        }
    }
}
