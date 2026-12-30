package org.openveyra.security;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

/**
 * Deterministic zero-trust policy decision and enforcement engine (Sentinel).
 * Default-deny, capability-based, replay-protected, budget-enforced, with emergency AI kill switch.
 * Never delegates privileged authorization decisions to an AI model.
 */
public final class SentinelEngine {
    public enum Capability {
        READ_TELEMETRY,
        READ_SBOM,
        RUN_JFR_CAPTURE,
        PROPOSE_TUNING,
        INVOKE_LOCAL_AI,
        INVOKE_EXTERNAL_AI
    }

    // Explicitly forbidden capabilities for AI/custom agents — never grantable.
    public static final Set<String> FORBIDDEN_ACTIONS = Set.of(
            "DISABLE_SENTINEL",
            "MODIFY_PERMISSIONS",
            "READ_RAW_CREDENTIALS",
            "MODIFY_BINARIES",
            "DELETE_AUDIT",
            "BYPASS_LICENSE",
            "EXEC_SHELL",
            "EXECUTE_FINANCIAL_TX",
            "MODIFY_BANKING_DATA"
    );

    public record ScopedToken(
            String tokenId,
            String agentId,
            Set<Capability> capabilities,
            Instant expiresAt,
            String nonce,
            int maxCalls
    ) {}

    public record Decision(boolean allowed, String reason) {}

    private static final Pattern ID_SAFE = Pattern.compile("[a-zA-Z0-9_.:-]{1,64}");
    private final AuditLedger audit;
    private final AtomicBoolean killSwitch = new AtomicBoolean(false);
    private final Map<String, Long> seenNonces = new HashMap<>();
    private final Map<String, Integer> callCounts = new HashMap<>();
    private final boolean bankingMode;

    public SentinelEngine(AuditLedger audit, boolean bankingMode) {
        this.audit = audit;
        this.bankingMode = bankingMode;
    }

    public void activateKillSwitch(String operator, String reason) {
        killSwitch.set(true);
        audit.append(System.currentTimeMillis(), operator, "KILL_SWITCH", "ACTIVATED", reason);
    }

    public boolean isKillSwitchActive() {
        return killSwitch.get();
    }

    public synchronized Decision authorize(ScopedToken token, Capability requested, String target, Instant now) {
        if (killSwitch.get()) {
            return deny("global", requested.name(), "emergency AI kill switch active");
        }
        if (token == null || !ID_SAFE.matcher(token.agentId()).matches()
                || token.nonce() == null || token.nonce().isBlank()) {
            return deny("unknown", requested.name(), "invalid token or identity");
        }
        if (target != null && !ID_SAFE.matcher(target).matches()) {
            return deny(token.agentId(), requested.name(), "invalid target argument");
        }
        if (token.expiresAt() == null || !now.isBefore(token.expiresAt())) {
            return deny(token.agentId(), requested.name(), "token expired");
        }
        if (seenNonces.containsKey(token.nonce())) {
            return deny(token.agentId(), requested.name(), "replay detected: nonce already consumed");
        }
        if (bankingMode && requested == Capability.INVOKE_EXTERNAL_AI) {
            return deny(token.agentId(), requested.name(), "blocked by Banking Mode: external AI disabled");
        }
        if (!token.capabilities().contains(requested)) {
            return deny(token.agentId(), requested.name(), "default-deny: capability not granted");
        }
        int used = callCounts.getOrDefault(token.tokenId(), 0);
        if (used >= token.maxCalls()) {
            return deny(token.agentId(), requested.name(), "execution budget exhausted");
        }

        // Prune expired nonces to bound memory.
        long cutoff = now.toEpochMilli();
        seenNonces.entrySet().removeIf(e -> e.getValue() < cutoff);
        if (seenNonces.size() >= 10_000) {
            return deny(token.agentId(), requested.name(), "nonce cache full (fail-closed)");
        }
        seenNonces.put(token.nonce(), token.expiresAt().toEpochMilli());
        callCounts.put(token.tokenId(), used + 1);
        audit.append(cutoff, token.agentId(), requested.name(), "ALLOW", "target=" + (target == null ? "none" : target));
        return new Decision(true, "authorized");
    }

    public Decision authorizeActionName(ScopedToken token, String rawAction, String target, Instant now) {
        if (rawAction == null || FORBIDDEN_ACTIONS.contains(rawAction.trim().toUpperCase())) {
            return deny(token == null ? "unknown" : token.agentId(), String.valueOf(rawAction), "action explicitly forbidden");
        }
        try {
            Capability cap = Capability.valueOf(rawAction.trim().toUpperCase());
            return authorize(token, cap, target, now);
        } catch (IllegalArgumentException e) {
            return deny(token == null ? "unknown" : token.agentId(), rawAction, "unknown action (default-deny)");
        }
    }

    private Decision deny(String actor, String action, String reason) {
        audit.append(System.currentTimeMillis(), actor, action, "DENY", reason);
        return new Decision(false, reason);
    }
}
