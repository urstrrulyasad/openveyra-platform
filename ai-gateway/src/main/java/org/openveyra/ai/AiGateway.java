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


/**
 * Zero-trust, provider-independent BYOAI gateway.
 * Every AI provider is treated as untrusted/potentially malicious.
 * Enforces: Sentinel authorization, Banking Mode external-AI lock, Shield SSRF endpoint validation,
 * Vault credential brokering (never leaks secrets into prompts/logs), strict response byte caps,
 * strict permutation output validation, token budgets, and deterministic non-AI fallback.
 */
public final class AiGateway {
    public static final int MAX_RESPONSE_BYTES = 65_536;
    public static final int MAX_OBSERVATIONS = 128;
    private static final Set<String> SAFE_SIGNALS = Set.of("heap_pressure", "deadlock",
            "thread_pressure", "cpu_saturation", "high_gc", "allocation_pressure",
            "latency_regression", "pool_pressure", "vulnerability_review");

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
        List<Integer> deterministicOrder;
        List<Observation> safe;
        try {
            deterministicOrder = validateIds(observations);
            safe = safeObservations(observations);
        } catch (IllegalArgumentException e) {
            return new TriageResult("deterministic-fallback", List.of(), true, "invalid observation metadata");
        }
        if (deterministicOrder.isEmpty()) {
            return new TriageResult("deterministic", List.of(), false, "no observations");
        }
        if (config == null || transport == null) {
            return new TriageResult("deterministic", deterministicOrder, false, "no AI provider configured");
        }
        try {
            validateConfig(config);
        } catch (IllegalArgumentException e) {
            return new TriageResult("deterministic-fallback", deterministicOrder, true, "provider configuration denied");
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
        if (config.vaultSecretName() != null && !config.vaultSecretName().isBlank()
                && !(transport instanceof HttpAiTransport)) {
            // A caller-supplied transport is never a credential authority.
            return new TriageResult("deterministic-fallback", deterministicOrder, true, "credential transport denied");
        }
        if (!config.localOnly()) {
            // Check the configured host policy here. The only credential-bearing
            // transport resolves once, rejects nonpublic addresses, and pins the socket.
            if (!(transport instanceof HttpAiTransport)
                    || shield.checkOutboundUri(config.endpoint(), null).action() != ShieldEngine.Action.ALLOW) {
                audit.append(now.toEpochMilli(), config.providerId(), "AI_ENDPOINT", "DENY", "host or transport denied");
                return new TriageResult("deterministic-fallback", deterministicOrder, true, "SSRF blocked");
            }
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
            byte[] raw = transport.call(config, apiKey, safe);
            if (raw == null || raw.length == 0 || raw.length > MAX_RESPONSE_BYTES) {
                audit.append(now.toEpochMilli(), token.agentId(), "AI_TRIAGE", "FALLBACK", "response byte bound refused");
                return new TriageResult("deterministic-fallback", deterministicOrder, true, "oversized or empty AI response");
            }
            String body = ProviderMessages.requireUtf8(raw);
            List<Integer> parsed = parseAndValidateOrder(body, deterministicOrder);
            audit.append(now.toEpochMilli(), token.agentId(), "AI_TRIAGE", "ALLOW", "provider=" + config.providerId());
            return new TriageResult("ai-ordered", parsed, false, "validated model ordering");
        } catch (Exception e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            audit.append(now.toEpochMilli(), token.agentId(), "AI_TRIAGE", "FALLBACK", e.getClass().getSimpleName());
            return new TriageResult("deterministic-fallback", deterministicOrder, true, "provider response unavailable or invalid");
        }
    }

    /** Strict parser accepting ONLY {"orderedObservationIds":[...exact permutation...]} — rejects extra claims/hallucinations. */
    static List<Integer> parseAndValidateOrder(String json, List<Integer> expectedIds) {
        if (json == null || json.length() > MAX_RESPONSE_BYTES || expectedIds == null
                || expectedIds.isEmpty() || expectedIds.size() > MAX_OBSERVATIONS)
            throw new IllegalArgumentException("Invalid AI response bounds");
        // Independently validate the canonical minimal codec response. Unlike
        // String.trim(), only JSON whitespace is allowed; NUL and other control
        // bytes cannot quietly disappear before validation.
        String trimmed = trimJsonWhitespace(json);
        if (!trimmed.startsWith("{\"orderedObservationIds\":[") || !trimmed.endsWith("]}"))
            throw new IllegalArgumentException("Unexpected AI response schema");
        String inside = trimJsonWhitespace(trimmed.substring("{\"orderedObservationIds\":[".length(), trimmed.length() - 2));
        String[] parts = inside.split(",", expectedIds.size() + 1);
        Set<Integer> expectedSet = new HashSet<>(expectedIds);
        if (parts.length != expectedIds.size() || expectedSet.size() != expectedIds.size())
            throw new IllegalArgumentException("Invalid AI permutation size");
        List<Integer> result = new java.util.ArrayList<>(parts.length);
        for (String p : parts) {
            String value = trimJsonWhitespace(p);
            if (!value.matches("[1-9][0-9]{0,9}")) throw new IllegalArgumentException("Invalid observation ID");
            int id = Integer.parseInt(value);
            if (!expectedSet.remove(id))
                throw new IllegalArgumentException("AI omitted, duplicated, or invented observation IDs");
            result.add(id);
        }
        return List.copyOf(result);
    }

    private static String trimJsonWhitespace(String value) {
        int start = 0, end = value.length();
        while (start < end && isJsonWhitespace(value.charAt(start))) start++;
        while (end > start && isJsonWhitespace(value.charAt(end - 1))) end--;
        return value.substring(start, end);
    }

    private static boolean isJsonWhitespace(char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    }

    private static List<Integer> validateIds(List<Observation> observations) {
        if (observations == null || observations.size() > MAX_OBSERVATIONS)
            throw new IllegalArgumentException("Invalid observation count");
        Set<Integer> seen = new HashSet<>();
        List<Integer> result = new java.util.ArrayList<>(observations.size());
        for (Observation o : observations) {
            if (o == null || o.id() <= 0 || !seen.add(o.id()))
                throw new IllegalArgumentException("Invalid or duplicate ID");
            result.add(o.id());
        }
        return List.copyOf(result);
    }

    /** Only fixed signal codes and local ephemeral IDs reach any provider transport. */
    static List<Observation> safeObservations(List<Observation> observations) {
        validateIds(observations);
        List<Observation> result = new java.util.ArrayList<>(observations.size());
        for (Observation o : observations) {
            if (o.signal() == null || !SAFE_SIGNALS.contains(o.signal()))
                throw new IllegalArgumentException("Unapproved signal");
            result.add(new Observation(o.id(), o.signal(), Map.of()));
        }
        return List.copyOf(result);
    }

    static ProviderCatalog.ProviderSpec validateConfig(ProviderConfig c) {
        if (c == null || c.providerId() == null || c.model() == null
                || !c.model().matches("[A-Za-z0-9_.:/-]{1,128}")
                || c.maxTokensPerCall() < 1 || c.maxTokensPerCall() > 4096)
            throw new IllegalArgumentException("Invalid provider configuration");
        var spec = ProviderCatalog.get(c.providerId());
        URI uri = c.endpoint();
        if (uri == null || uri.getHost() == null || uri.getRawUserInfo() != null
                || uri.getRawQuery() != null || uri.getRawFragment() != null
                || c.localOnly() != spec.localOnly())
            throw new IllegalArgumentException("Provider origin denied");
        if (spec.localOnly()) {
            String host = uri.getHost();
            if (!"http".equals(uri.getScheme()) || !("127.0.0.1".equals(host) || "[::1]".equals(host))
                    || uri.getPort() < 1 || uri.getPort() > 65535
                    || !spec.defaultEndpoint().getRawPath().equals(uri.getRawPath())
                    || (c.vaultSecretName() != null && !c.vaultSecretName().isBlank()))
                throw new IllegalArgumentException("Local provider requires literal loopback and catalog path");
        } else if (ResourceEndpoint.required(c.providerId())) {
            URI approved = ResourceEndpoint.resolve(c.providerId(), uri.getHost());
            if (!uri.toASCIIString().equals(approved.toASCIIString())
                    || !ResourceEndpoint.credential(approved, c.model()).equals(c.vaultSecretName()))
                throw new IllegalArgumentException("Resource credential does not match destination");
        } else {
            if (!ProviderCatalog.supportsFixedEndpoint(c.providerId())
                    || !"https".equals(uri.getScheme()) || !spec.defaultEndpoint().equals(uri)
                    || c.vaultSecretName() == null || !c.vaultSecretName().matches("[A-Za-z0-9_.-]{1,128}"))
                throw new IllegalArgumentException("External provider configuration denied");
        }
        return spec;
    }

    static boolean publicAddress(InetAddress address) {
        if (ShieldEngine.isDisallowedIp(address)) return false;
        byte[] b = address.getAddress();
        if (b.length == 16) {
            int first = b[0] & 255, second = b[1] & 255, third = b[2] & 255, fourth = b[3] & 255;
            // Global unicast only; exclude special-assignment, documentation and 6to4 transition ranges.
            return (first & 0xe0) == 0x20
                    && !(first == 0x20 && second == 1 && (third < 2 || third == 0x0d && fourth == 0xb8))
                    && !(first == 0x20 && second == 2)
                    && !(first == 0x3f && second == 0xff && (third & 0xf0) == 0);
        }
        if (b.length == 4) {
            int first = b[0] & 255, second = b[1] & 255, third = b[2] & 255;
            return first != 0 && first < 224
                    && !(first == 192 && second == 0 && (third == 0 || third == 2))
                    && !(first == 192 && second == 88 && third == 99)
                    && !(first == 198 && (second == 18 || second == 19 || second == 51 && third == 100))
                    && !(first == 203 && second == 0 && third == 113);
        }
        return false;
    }
}
