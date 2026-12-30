package org.openveyra.ai;

import org.openveyra.security.AuditLedger;
import org.openveyra.security.LocalVault;
import org.openveyra.security.SentinelEngine;
import org.openveyra.shield.ShieldEngine;

import java.net.InetAddress;
import java.net.URI;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Zero-trust, provider-independent BYOAI gateway.
 * Every AI provider is treated as untrusted/potentially malicious.
 * Enforces: Sentinel authorization, Banking Mode external-AI lock, Shield SSRF endpoint validation,
 * Vault credential brokering (never leaks secrets into prompts/logs), strict response byte caps,
 * strict permutation output validation, token budgets, and deterministic non-AI fallback.
 */
public final class AiGateway {
    public static final int MAX_RESPONSE_BYTES = 65_536;

    public record Observation(int id, String signal, Map<String, Long> metrics) {}

    public record ProviderConfig(
            String providerId,
            URI endpoint,
            String model,
            boolean localOnly,
            String vaultSecretName,
            int maxTokensPerCall
    ) {}

    public record TriageResult(String mode, List<Integer> orderedIds, boolean usedFallback, String reason) {}

    @FunctionalInterface
    public interface ProviderTransport {
        byte[] call(ProviderConfig config, String brokeredApiKeyOrNull, List<Observation> observations) throws Exception;
    }

    private final SentinelEngine sentinel;
    private final LocalVault vault;
    private final ShieldEngine shield;
    private final AuditLedger audit;
    private final boolean bankingMode;

    public AiGateway(SentinelEngine sentinel, LocalVault vault, ShieldEngine shield, AuditLedger audit, boolean bankingMode) {
        this.sentinel = sentinel;
        this.vault = vault;
        this.shield = shield;
        this.audit = audit;
        this.bankingMode = bankingMode;
    }

    public TriageResult triage(
            SentinelEngine.ScopedToken token,
            ProviderConfig config,
            List<Observation> observations,
            ProviderTransport transport,
            Instant now) {
        List<Integer> deterministicOrder = observations.stream().map(Observation::id).toList();
        if (observations.isEmpty()) {
            return new TriageResult("deterministic", List.of(), false, "no observations");
        }
        if (config == null || transport == null) {
            return new TriageResult("deterministic", deterministicOrder, false, "no AI provider configured");
        }

        SentinelEngine.Capability requiredCap = config.localOnly()
                ? SentinelEngine.Capability.INVOKE_LOCAL_AI
                : SentinelEngine.Capability.INVOKE_EXTERNAL_AI;
        SentinelEngine.Decision auth = sentinel.authorize(token, requiredCap, config.providerId(), now);
        if (!auth.allowed()) {
            return new TriageResult("deterministic-fallback", deterministicOrder, true, "sentinel denied: " + auth.reason());
        }
        if (bankingMode && !config.localOnly()) {
            return new TriageResult("deterministic-fallback", deterministicOrder, true, "Banking Mode blocks external AI");
        }
        if (!config.localOnly()) {
            try {
                InetAddress resolved = InetAddress.getByName(config.endpoint().getHost());
                ShieldEngine.ShieldEvent ssrf = shield.checkOutboundUri(config.endpoint(), resolved);
                if (ssrf.action() == ShieldEngine.Action.BLOCK) {
                    audit.append(now.toEpochMilli(), config.providerId(), "AI_ENDPOINT", "DENY", ssrf.reason());
                    return new TriageResult("deterministic-fallback", deterministicOrder, true, "SSRF blocked: " + ssrf.reason());
                }
            } catch (Exception e) {
                return new TriageResult("deterministic-fallback", deterministicOrder, true, "endpoint validation failed");
            }
        } else if (!isLoopback(config.endpoint())) {
            return new TriageResult("deterministic-fallback", deterministicOrder, true, "local-only provider must bind loopback");
        }

        String apiKey = null;
        if (config.vaultSecretName() != null && !config.vaultSecretName().isBlank()) {
            try {
                apiKey = vault.getScopedInternal(config.providerId(), config.vaultSecretName());
            } catch (Exception e) {
                return new TriageResult("deterministic-fallback", deterministicOrder, true, "vault credential unavailable");
            }
        }

        try {
            byte[] raw = transport.call(config, apiKey, observations);
            if (raw == null || raw.length > MAX_RESPONSE_BYTES) {
                return new TriageResult("deterministic-fallback", deterministicOrder, true, "oversized or empty AI response");
            }
            String body = new String(raw, java.nio.charset.StandardCharsets.UTF_8);
            List<Integer> parsed = parseAndValidateOrder(body, deterministicOrder);
            audit.append(now.toEpochMilli(), token.agentId(), "AI_TRIAGE", "ALLOW", "provider=" + config.providerId());
            return new TriageResult("ai-ordered", parsed, false, "validated model ordering");
        } catch (Exception e) {
            audit.append(now.toEpochMilli(), token.agentId(), "AI_TRIAGE", "FALLBACK", e.getClass().getSimpleName());
            return new TriageResult("deterministic-fallback", deterministicOrder, true, "invalid or malicious AI output");
        }
    }

    /** Strict parser accepting ONLY {"orderedObservationIds":[...exact permutation...]} — rejects extra claims/hallucinations. */
    static List<Integer> parseAndValidateOrder(String json, List<Integer> expectedIds) {
        String trimmed = json.trim();
        if (!trimmed.startsWith("{\"orderedObservationIds\":[") || !trimmed.endsWith("]}")) {
            throw new IllegalArgumentException("Unexpected AI response schema");
        }
        String inside = trimmed.substring("{\"orderedObservationIds\":[".length(), trimmed.length() - 2).trim();
        if (inside.isEmpty()) {
            throw new IllegalArgumentException("Empty AI ordering");
        }
        String[] parts = inside.split(",");
        List<Integer> result = new java.util.ArrayList<>(parts.length);
        for (String p : parts) {
            result.add(Integer.parseInt(p.trim()));
        }
        Set<Integer> expectedSet = new HashSet<>(expectedIds);
        if (result.size() != expectedIds.size() || !new HashSet<>(result).equals(expectedSet)) {
            throw new IllegalArgumentException("AI omitted, duplicated, or invented observation IDs");
        }
        return result;
    }

    private static boolean isLoopback(URI uri) {
        if (uri == null || uri.getHost() == null) return false;
        String host = uri.getHost();
        return "127.0.0.1".equals(host) || "localhost".equals(host) || "::1".equals(host) || "[::1]".equals(host);
    }
}
