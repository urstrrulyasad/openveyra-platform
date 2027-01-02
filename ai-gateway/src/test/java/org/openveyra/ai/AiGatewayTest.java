package org.openveyra.ai;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.security.AuditLedger;
import org.openveyra.security.LocalVault;
import org.openveyra.security.SentinelEngine;
import org.openveyra.shield.ShieldEngine;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class AiGatewayTest {
    @TempDir
    Path temp;

    @Test
    void acceptsValidatedOrderingFromLocalProviderAndRejectsMaliciousResponses() throws Exception {
        AuditLedger audit = new AuditLedger();
        SentinelEngine sentinel = new SentinelEngine(audit, true);
        LocalVault vault = new LocalVault(LocalVault.deriveKey("strong-vault-pass!".toCharArray(), LocalVault.generateSalt()), audit);
        ShieldEngine shield = new ShieldEngine(ShieldEngine.ShieldPolicy.bankingDefault(temp));
        AiGateway gw = new AiGateway(sentinel, vault, shield, audit, true);

        Instant now = Instant.parse("2026-12-30T12:00:00Z");
        List<AiGateway.Observation> obs = List.of(
                new AiGateway.Observation(1, "heap_pressure", Map.of("pct", 90L)),
                new AiGateway.Observation(2, "deadlock", Map.of("count", 1L))
        );
        AiGateway.ProviderConfig local = new AiGateway.ProviderConfig(
                "ollama", URI.create("http://127.0.0.1:11434/api/chat"), "local-model", true, null, 512);

        // Valid permutation accepted
        SentinelEngine.ScopedToken t1 = new SentinelEngine.ScopedToken(
                "t1", "diag", Set.of(SentinelEngine.Capability.INVOKE_LOCAL_AI), now.plusSeconds(60), "n1", 2);
        AiGateway.TriageResult ok = gw.triage(t1, local, obs,
                (cfg, key, items) -> {
                    assertNull(key);
                    assertTrue(items.stream().allMatch(item -> item.metrics().isEmpty()));
                    return "{\"orderedObservationIds\":[2,1]}".getBytes(StandardCharsets.UTF_8);
                }, now);
        assertFalse(ok.usedFallback());
        assertEquals(List.of(2, 1), ok.orderedIds());

        // Malicious prompt-injection / hallucinated extra field rejected -> deterministic fallback
        SentinelEngine.ScopedToken t2 = new SentinelEngine.ScopedToken(
                "t2", "diag", Set.of(SentinelEngine.Capability.INVOKE_LOCAL_AI), now.plusSeconds(60), "n2", 2);
        AiGateway.TriageResult bad = gw.triage(t2, local, obs,
                (cfg, key, items) -> "{\"orderedObservationIds\":[99,1],\"exec\":\"rm -rf /\"}".getBytes(StandardCharsets.UTF_8), now);
        assertTrue(bad.usedFallback());
        assertEquals(List.of(1, 2), bad.orderedIds());

        // Oversized response rejected
        SentinelEngine.ScopedToken t3 = new SentinelEngine.ScopedToken(
                "t3", "diag", Set.of(SentinelEngine.Capability.INVOKE_LOCAL_AI), now.plusSeconds(60), "n3", 2);
        AiGateway.TriageResult huge = gw.triage(t3, local, obs,
                (cfg, key, items) -> new byte[AiGateway.MAX_RESPONSE_BYTES + 10], now);
        assertTrue(huge.usedFallback());

        // Banking Mode blocks external AI provider
        AiGateway.ProviderConfig ext = new AiGateway.ProviderConfig(
                "openai", ProviderCatalog.get("openai").defaultEndpoint(), "model-x", false, "api_key", 512);
        SentinelEngine.ScopedToken t4 = new SentinelEngine.ScopedToken(
                "t4", "diag", Set.of(SentinelEngine.Capability.INVOKE_EXTERNAL_AI), now.plusSeconds(60), "n4", 2);
        AiGateway.TriageResult blocked = gw.triage(t4, ext, obs,
                (cfg, key, items) -> "{\"orderedObservationIds\":[2,1]}".getBytes(StandardCharsets.UTF_8), now);
        assertTrue(blocked.usedFallback());
        assertTrue(blocked.reason().contains("Banking Mode"));
    }

    @Test
    void blocksSsrfCustomEndpointAndNeverUsesLocalOnlyOnPublicHost() throws Exception {
        AuditLedger audit = new AuditLedger();
        SentinelEngine sentinel = new SentinelEngine(audit, false);
        LocalVault vault = new LocalVault(LocalVault.deriveKey("strong-vault-pass!".toCharArray(), LocalVault.generateSalt()), audit);
        ShieldEngine shield = new ShieldEngine(ShieldEngine.ShieldPolicy.bankingDefault(temp));
        AiGateway gw = new AiGateway(sentinel, vault, shield, audit, false);
        Instant now = Instant.parse("2026-12-30T12:00:00Z");
        List<AiGateway.Observation> obs = List.of(new AiGateway.Observation(1, "heap_pressure", Map.of("pct", 90L)));

        // SSRF metadata endpoint blocked
        AiGateway.ProviderConfig ssrfCfg = new AiGateway.ProviderConfig(
                "openai", URI.create("http://169.254.169.254/latest/meta-data/"), "m", false, "api_key", 256);
        SentinelEngine.ScopedToken t1 = new SentinelEngine.ScopedToken(
                "t1", "diag", Set.of(SentinelEngine.Capability.INVOKE_EXTERNAL_AI), now.plusSeconds(60), "n1", 2);
        AiGateway.TriageResult res = gw.triage(t1, ssrfCfg, obs, (c, k, o) -> {
            fail("Transport must not be invoked on SSRF endpoint!");
            return new byte[0];
        }, now);
        assertTrue(res.usedFallback());
        assertTrue(res.reason().contains("denied"));

        // Local-only provider pointing to non-loopback rejected
        AiGateway.ProviderConfig nonLoop = new AiGateway.ProviderConfig(
                "ollama", URI.create("http://example.com:11434/api/chat"), "m", true, null, 256);
        SentinelEngine.ScopedToken t2 = new SentinelEngine.ScopedToken(
                "t2", "diag", Set.of(SentinelEngine.Capability.INVOKE_LOCAL_AI), now.plusSeconds(60), "n2", 2);
        AiGateway.TriageResult res2 = gw.triage(t2, nonLoop, obs, (c, k, o) -> {
            fail("Transport must not be invoked on non-loopback local-only config!");
            return new byte[0];
        }, now);
        assertTrue(res2.usedFallback());
    }

    @Test
    void rejectsMalformedOrderAndDataOrProviderPolicyBypass() throws Exception {
        for (String bad : List.of("{\"orderedObservationIds\":[1,2,]}",
                "{\"orderedObservationIds\":[+1,2]}", "{\"orderedObservationIds\":[01,2]}",
                "{\"orderedObservationIds\":[1,1]}", "{\"orderedObservationIds\":[1,2],\"tool\":\"execute\"}")) {
            assertThrows(IllegalArgumentException.class, () -> AiGateway.parseAndValidateOrder(bad, List.of(1,2)));
        }
        assertThrows(IllegalArgumentException.class, () -> AiGateway.parseAndValidateOrder(
                "{\"orderedObservationIds\":[1,1]}", List.of(1,1)));
        for (String bad : List.of("\0{\"orderedObservationIds\":[1,2]}",
                "{\"orderedObservationIds\":[1,2]}\0", "{\"orderedObservationIds\":[1,\0132]}",
                "{\"orderedObservationIds\":[1,2]} {}", "{\"orderedObservationIds\":[1,2],\"orderedObservationIds\":[2,1]}",
                "{\"orderedObservationIds\":[1.0,2]}", "{\"orderedObservationIds\":[1e0,2]}")) {
            assertThrows(IllegalArgumentException.class, () -> AiGateway.parseAndValidateOrder(bad, List.of(1,2)));
        }

        assertFalse(AiGateway.publicAddress(java.net.InetAddress.getByName("fc00::1")));
        assertFalse(AiGateway.publicAddress(java.net.InetAddress.getByName("100.64.0.1")));

        AuditLedger audit = new AuditLedger();
        SentinelEngine sentinel = new SentinelEngine(audit, false);
        LocalVault vault = new LocalVault(LocalVault.deriveKey("strong-vault-pass!".toCharArray(), LocalVault.generateSalt()), audit);
        AiGateway gw = new AiGateway(sentinel, vault, new ShieldEngine(ShieldEngine.ShieldPolicy.bankingDefault(temp)), audit, false);
        Instant now = Instant.parse("2026-12-30T12:00:00Z");
        var valid = List.of(new AiGateway.Observation(1, "heap_pressure", Map.of("sensitive_metric_name", 1234L)));
        var local = new AiGateway.ProviderConfig("ollama", URI.create("http://127.0.0.1:11434/api/chat"), "m", true, null, 256);
        var token = new SentinelEngine.ScopedToken("t", "diag", Set.of(SentinelEngine.Capability.INVOKE_LOCAL_AI), now.plusSeconds(60), "nonce", 2);
        var denied = (AiGateway.ProviderTransport) (cfg, key, items) -> {
            fail("Untrusted metadata/config must not reach transport"); return null;
        };
        assertTrue(gw.triage(token, local, List.of(new AiGateway.Observation(1, "private_account_identifier", Map.of())), denied, now).usedFallback());
        assertTrue(gw.triage(token, local, List.of(valid.get(0), valid.get(0)), denied, now).usedFallback());
        for (var invalid : List.of(
                new AiGateway.ProviderConfig("openai", local.endpoint(), "m", true, null, 256),
                new AiGateway.ProviderConfig("unknown", local.endpoint(), "m", true, null, 256),
                new AiGateway.ProviderConfig("ollama", URI.create("http://localhost:11434/api/chat"), "m", true, null, 256),
                new AiGateway.ProviderConfig("ollama", URI.create("http://127.0.0.1:11434/admin"), "m", true, null, 256),
                new AiGateway.ProviderConfig("ollama", local.endpoint(), "m", true, "secret", 256),
                new AiGateway.ProviderConfig("ollama", local.endpoint(), "m", true, null, 0))) {
            assertTrue(gw.triage(token, invalid, valid, denied, now).usedFallback());
        }
        var external = new AiGateway.ProviderConfig("openai", ProviderCatalog.get("openai").defaultEndpoint(), "m", false, "secret", 256);
        var extToken = new SentinelEngine.ScopedToken("t-ext", "diag", Set.of(SentinelEngine.Capability.INVOKE_EXTERNAL_AI), now.plusSeconds(60), "nonce-ext", 2);
        assertTrue(gw.triage(extToken, external, valid, denied, now).usedFallback());
    }
}
