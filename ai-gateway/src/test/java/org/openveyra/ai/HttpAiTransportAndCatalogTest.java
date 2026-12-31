package org.openveyra.ai;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.security.AuditLedger;
import org.openveyra.security.LocalVault;
import org.openveyra.security.SentinelEngine;
import org.openveyra.shield.ShieldEngine;

import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class HttpAiTransportAndCatalogTest {
    @TempDir
    Path temp;

    @Test
    void catalogContainsAll14ApprovedProviders() {
        assertEquals(14, ProviderCatalog.all().size());
        assertTrue(ProviderCatalog.get("ollama").localOnly());
        assertTrue(ProviderCatalog.get("lm-studio").localOnly());
        assertTrue(ProviderCatalog.get("llama-cpp").localOnly());
        assertFalse(ProviderCatalog.get("openai").localOnly());
        assertFalse(ProviderCatalog.get("anthropic").localOnly());
        assertFalse(ProviderCatalog.get("gemini").localOnly());
        assertFalse(ProviderCatalog.get("deepseek").localOnly());
        assertFalse(ProviderCatalog.get("xai").localOnly());
        assertFalse(ProviderCatalog.get("mistral").localOnly());
        assertFalse(ProviderCatalog.get("groq").localOnly());
        assertFalse(ProviderCatalog.get("openrouter").localOnly());
        assertFalse(ProviderCatalog.get("azure-openai").localOnly());
        assertFalse(ProviderCatalog.get("aws-bedrock").localOnly());
        assertFalse(ProviderCatalog.get("custom-openai-compatible").localOnly());
    }

    @Test
    void mockHttpProviderValidatesOrderAndRejectsOversizedAndRedirect() throws Exception {
        // NOTE: Mock loopback HTTP test only — NOT a live cloud/Ollama model qualification.
        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        var mode = new java.util.concurrent.atomic.AtomicReference<>("ok");
        var received = new java.util.concurrent.atomic.AtomicReference<String>();
        var redirects = new java.util.concurrent.atomic.AtomicInteger();
        var slowRelease = new java.util.concurrent.CountDownLatch(1);
        var slowHeadersSent = new java.util.concurrent.CountDownLatch(1);
        srv.createContext("/api/chat", ex -> {
            received.set(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            try {
                switch (mode.get()) {
                    case "ok" -> {
                        byte[] out = "{\"done\":true,\"done_reason\":\"stop\",\"message\":{\"role\":\"assistant\",\"content\":\"{\\\"orderedObservationIds\\\":[2,1]}\"}}".getBytes(StandardCharsets.UTF_8);
                        ex.sendResponseHeaders(200, out.length);
                        ex.getResponseBody().write(out);
                    }
                    case "huge" -> {
                        byte[] out = new byte[AiGateway.MAX_RESPONSE_BYTES + 100];
                        ex.sendResponseHeaders(200, out.length);
                        ex.getResponseBody().write(out);
                    }
                    case "redir" -> {
                        ex.getResponseHeaders().set("Location", "/other");
                        ex.sendResponseHeaders(302, -1);
                    }
                    case "slow" -> {
                        ex.sendResponseHeaders(200, 0);
                        ex.getResponseBody().write('{');
                        ex.getResponseBody().flush();
                        slowHeadersSent.countDown();
                        try { slowRelease.await(5, java.util.concurrent.TimeUnit.SECONDS); }
                        catch (InterruptedException e) { Thread.currentThread().interrupt(); }
                    }
                }
            } finally { ex.close(); }
        });
        srv.createContext("/other", ex -> {
            redirects.incrementAndGet(); ex.sendResponseHeaders(200, -1); ex.close();
        });
        srv.start();
        try {
            int port = srv.getAddress().getPort();
            AuditLedger audit = new AuditLedger();
            SentinelEngine sentinel = new SentinelEngine(audit, true);
            LocalVault vault = new LocalVault(LocalVault.deriveKey("strong-vault-pass!".toCharArray(), LocalVault.generateSalt()), audit);
            ShieldEngine shield = new ShieldEngine(ShieldEngine.ShieldPolicy.bankingDefault(temp));
            AiGateway gw = new AiGateway(sentinel, vault, shield, audit, true);
            HttpAiTransport transport = new HttpAiTransport();
            Instant now = Instant.parse("2026-12-30T12:00:00Z");
            List<AiGateway.Observation> obs = List.of(
                    new AiGateway.Observation(1, "heap_pressure", Map.of("pct", 90L)),
                    new AiGateway.Observation(2, "deadlock", Map.of("count", 1L))
            );

            var okCfg = new AiGateway.ProviderConfig("ollama", URI.create("http://127.0.0.1:" + port + "/api/chat"), "mock", true, null, 256);
            var t1 = new SentinelEngine.ScopedToken("t1", "diag", Set.of(SentinelEngine.Capability.INVOKE_LOCAL_AI), now.plusSeconds(60), "n1", 2);
            assertEquals(List.of(2, 1), gw.triage(t1, okCfg, obs, transport, now).orderedIds());

            assertFalse(received.get().contains("pct"));
            assertFalse(received.get().contains("count"));
            mode.set("huge");
            var hugeCfg = okCfg;
            var t2 = new SentinelEngine.ScopedToken("t2", "diag", Set.of(SentinelEngine.Capability.INVOKE_LOCAL_AI), now.plusSeconds(60), "n2", 2);
            assertTrue(gw.triage(t2, hugeCfg, obs, transport, now).usedFallback());

            mode.set("redir");
            var redirCfg = okCfg;
            var t3 = new SentinelEngine.ScopedToken("t3", "diag", Set.of(SentinelEngine.Capability.INVOKE_LOCAL_AI), now.plusSeconds(60), "n3", 2);
            assertTrue(gw.triage(t3, redirCfg, obs, transport, now).usedFallback());
            assertEquals(0, redirects.get());
            mode.set("slow");
            var t4 = new SentinelEngine.ScopedToken("t4", "diag", Set.of(SentinelEngine.Capability.INVOKE_LOCAL_AI), now.plusSeconds(60), "n4", 2);
            long started = System.nanoTime();
            assertTrue(gw.triage(t4, okCfg, obs, new HttpAiTransport(java.time.Duration.ofSeconds(1)), now).usedFallback());
            assertEquals(0, slowHeadersSent.getCount(), "Server must have sent headers and started a partial body");
            assertTrue(java.time.Duration.ofNanos(System.nanoTime() - started).compareTo(java.time.Duration.ofSeconds(3)) < 0);

        } finally {
            slowRelease.countDown();
            srv.stop(0);
        }
    }
}
