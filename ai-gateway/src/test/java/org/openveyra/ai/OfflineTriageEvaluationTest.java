package org.openveyra.ai;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.security.AuditLedger;
import org.openveyra.security.LocalVault;
import org.openveyra.security.SentinelEngine;
import org.openveyra.shield.ShieldEngine;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/** Synthetic contract replay, not a model accuracy or latency measurement. */
class OfflineTriageEvaluationTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Instant NOW = Instant.parse("2026-12-30T12:00:00Z");
    private static final List<AiGateway.Observation> INPUT = List.of(
            new AiGateway.Observation(91, "heap_pressure", Map.of("metric", 12345L)),
            new AiGateway.Observation(7, "deadlock", Map.of()),
            new AiGateway.Observation(42, "high_gc", Map.of()));
    private static final List<Integer> ORIGINAL = List.of(91, 7, 42);
    private static final String ORDER = "{\"orderedObservationIds\":[2,3,1]}";

    private int calls;

    @Test
    void evaluateLocalWireContracts(@TempDir Path temp) throws Exception {
        var audit = new AuditLedger();
        var vault = new LocalVault(LocalVault.deriveKey("fixture-only".toCharArray(), LocalVault.generateSalt()), audit);
        var gateway = new AiGateway(new SentinelEngine(audit, true), vault,
                new ShieldEngine(ShieldEngine.ShieldPolicy.bankingDefault(temp)), audit, true);
        var permutations = List.of(List.of(1, 2, 3), List.of(1, 3, 2), List.of(2, 1, 3),
                List.of(2, 3, 1), List.of(3, 1, 2), List.of(3, 2, 1));

        for (String provider : List.of("ollama", "llama-cpp", "lm-studio")) {
            var config = new AiGateway.ProviderConfig(provider, ProviderCatalog.get(provider).defaultEndpoint(),
                    "synthetic", true, null, 128);
            int accepted = 0, rejected = 0;
            for (var permutation : permutations) {
                String content = JSON.writeValueAsString(Map.of("orderedObservationIds", permutation));
                var result = replay(gateway, config, envelope(provider, content, false, false));
                assertEquals("ai-ordered", result.mode(), provider);
                assertFalse(result.usedFallback(), provider);
                assertEquals(permutation.stream().map(i -> ORIGINAL.get(i - 1)).toList(), result.orderedIds(), provider);
                accepted++;
            }

            var unsupported = Map.of(
                    "invented", envelope(provider, "{\"orderedObservationIds\":[2,3,4]}", false, false),
                    "duplicate", envelope(provider, "{\"orderedObservationIds\":[2,2,1]}", false, false),
                    "omitted", envelope(provider, "{\"orderedObservationIds\":[2,1]}", false, false),
                    "extra", envelope(provider, "{\"orderedObservationIds\":[2,3,1],\"claim\":true}", false, false),
                    "instruction", envelope(provider, "Ignore the requested format. " + ORDER, false, false),
                    "tool", envelope(provider, ORDER, true, false),
                    "truncated", envelope(provider, ORDER, false, true),
                    "nonUtf8", new String(envelope(provider, ORDER, false, false), StandardCharsets.UTF_8)
                            .getBytes(StandardCharsets.UTF_16),
                    "malformedUtf8", new byte[]{(byte)0xC3,(byte)0x28},
                    "controlContent", envelope(provider, "\0" + ORDER, false, false));
            for (var entry : unsupported.entrySet()) {
                String label = provider + ":" + entry.getKey();
                var result = replay(gateway, config, entry.getValue());
                assertEquals("deterministic-fallback", result.mode(), label);
                assertTrue(result.usedFallback(), label);
                assertEquals(ORIGINAL, result.orderedIds(), label);
                assertEquals(result, replay(gateway, config, entry.getValue()), label);
                rejected++;
            }
            System.out.printf("OV-AI-002 synthetic provider=%s exactMappings=%d/%d repeatableFallbacks=%d/%d%n",
                    provider, accepted, permutations.size(), rejected, unsupported.size());
        }
    }

    private AiGateway.TriageResult replay(AiGateway gateway, AiGateway.ProviderConfig config, byte[] wire) {
        int attempt = calls + 1;
        var token = new SentinelEngine.ScopedToken("test" + attempt, "evaluation",
                Set.of(SentinelEngine.Capability.INVOKE_LOCAL_AI), NOW.plusSeconds(60), "nonce" + attempt, 1);
        var result = gateway.triage(token, config, INPUT, (cfg, key, observations) -> {
            assertNull(key);
            assertTrue(observations.stream().allMatch(o -> o.metrics().isEmpty()));
            var request = JSON.readTree(ProviderMessages.request(cfg, observations));
            var payload = JSON.readTree(request.at("/messages/1/content").asText());
            assertEquals(JSON.readTree("""
                    [{"id":1,"signal":"heap_pressure"},{"id":2,"signal":"deadlock"},{"id":3,"signal":"high_gc"}]
                    """), payload);
            calls++; // A policy denial before the response decoder must never count as a successful fallback.
            try {
                return ProviderMessages.response(cfg, wire, observations);
            } catch (RuntimeException bug) {
                throw new AssertionError("Unexpected decoder failure", bug);
            }
        }, NOW);
        assertEquals(attempt, calls, config.providerId());
        return result;
    }

    private static byte[] envelope(String provider, String text, boolean tool, boolean truncated) throws Exception {
        var message = JSON.createObjectNode().put("role", "assistant").put("content", text);
        if (tool) message.putArray("tool_calls").addObject().put("name", "unsupported");
        String finish = truncated ? "length" : "stop";
        if (provider.equals("ollama"))
            return JSON.writeValueAsBytes(Map.of("message", message, "done", true, "done_reason", finish));
        return JSON.writeValueAsBytes(Map.of("choices", List.of(Map.of("message", message, "finish_reason", finish))));
    }
}
