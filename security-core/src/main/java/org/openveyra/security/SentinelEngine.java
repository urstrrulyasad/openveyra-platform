package org.openveyra.security;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

/**
 * Deterministic zero-trust policy decision and enforcement engine (Sentinel).
 * Default-deny, capability-based, persistent replay-protected, revocable, quarantined,
 * cross-agent delegation-safe, budget-enforced, with emergency AI kill switch.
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
    private static final int MAX_NONCES = 10_000;
    private static final int MAX_CALL_BUCKETS = 10_000;

    private final AuditLedger audit;
    private final boolean bankingMode;
    private final Path nonceStorePath;
    private final AtomicBoolean killSwitch = new AtomicBoolean(false);
    private final Map<String, Long> seenNonces = new HashMap<>();
    private final Map<String, Long> callExpiries = new HashMap<>();
    private final Map<String, Integer> callCounts = new HashMap<>();
    private final Set<String> revokedTokenIds = new HashSet<>();
    private final Set<String> quarantinedAgents = new HashSet<>();

    public SentinelEngine(AuditLedger audit, boolean bankingMode) {
        this(audit, bankingMode, null);
    }

    public SentinelEngine(AuditLedger audit, boolean bankingMode, Path nonceStorePath) {
        this.audit = audit;
        this.bankingMode = bankingMode;
        this.nonceStorePath = nonceStorePath;
        if (nonceStorePath != null && Files.isRegularFile(nonceStorePath)) {
            loadNonces();
        }
    }

    public void activateKillSwitch(String operator, String reason) {
        killSwitch.set(true);
        audit.append(System.currentTimeMillis(), operator, "KILL_SWITCH", "ACTIVATED", reason);
    }

    public boolean isKillSwitchActive() {
        return killSwitch.get();
    }

    public synchronized void revokeToken(String tokenId, String operator, String reason) {
        revokedTokenIds.add(tokenId);
        audit.append(System.currentTimeMillis(), operator, "REVOKE_TOKEN", "REVOKED", tokenId + ":" + reason);
    }

    public synchronized void quarantineAgent(String agentId, String operator, String reason) {
        quarantinedAgents.add(agentId);
        audit.append(System.currentTimeMillis(), operator, "QUARANTINE_AGENT", "QUARANTINED", agentId + ":" + reason);
    }

    public synchronized boolean isQuarantined(String agentId) {
        return quarantinedAgents.contains(agentId);
    }

    /** Prevents confused-deputy escalation: delegated token cannot widen parent capabilities, expiry, or budget. */
    public ScopedToken delegate(ScopedToken parent, String childTokenId, String childAgentId,
                                Set<Capability> requestedCaps, Instant childExpiry, String childNonce, int childMaxCalls) {
        if (parent == null || !parent.capabilities().containsAll(requestedCaps)) {
            throw new SecurityException("Delegation cannot widen parent capabilities");
        }
        if (childExpiry == null || childExpiry.isAfter(parent.expiresAt())) {
            throw new SecurityException("Delegation cannot extend parent expiry");
        }
        if (childMaxCalls <= 0 || childMaxCalls > parent.maxCalls()) {
            throw new SecurityException("Delegation cannot exceed parent call budget");
        }
        return new ScopedToken(childTokenId, childAgentId, Collections.unmodifiableSet(new HashSet<>(requestedCaps)),
                childExpiry, childNonce, childMaxCalls);
    }

    public synchronized Decision authorize(ScopedToken token, Capability requested, String target, Instant now) {
        if (killSwitch.get()) {
            return deny("global", requested.name(), "emergency AI kill switch active");
        }
        if (token == null || !ID_SAFE.matcher(token.agentId()).matches()
                || !ID_SAFE.matcher(token.tokenId()).matches()
                || token.nonce() == null || !ID_SAFE.matcher(token.nonce()).matches()) {
            return deny("unknown", requested.name(), "invalid token or identity");
        }
        if (quarantinedAgents.contains(token.agentId())) {
            return deny(token.agentId(), requested.name(), "agent quarantined");
        }
        if (revokedTokenIds.contains(token.tokenId())) {
            return deny(token.agentId(), requested.name(), "token revoked");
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

        long cutoff = now.toEpochMilli();
        seenNonces.entrySet().removeIf(e -> e.getValue() < cutoff);
        callExpiries.entrySet().removeIf(e -> {
            if (e.getValue() < cutoff) {
                callCounts.remove(e.getKey());
                return true;
            }
            return false;
        });

        int used = callCounts.getOrDefault(token.tokenId(), 0);
        if (used >= token.maxCalls()) {
            return deny(token.agentId(), requested.name(), "execution budget exhausted");
        }
        if (seenNonces.size() >= MAX_NONCES || (callCounts.size() >= MAX_CALL_BUCKETS && !callCounts.containsKey(token.tokenId()))) {
            return deny(token.agentId(), requested.name(), "sentinel state cache full (fail-closed)");
        }

        seenNonces.put(token.nonce(), token.expiresAt().toEpochMilli());
        callCounts.put(token.tokenId(), used + 1);
        callExpiries.put(token.tokenId(), token.expiresAt().toEpochMilli());
        if (nonceStorePath != null && !persistNonces()) {
            seenNonces.remove(token.nonce());
            return deny(token.agentId(), requested.name(), "persistent replay store failure (fail-closed)");
        }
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

    private void loadNonces() {
        try {
            for (String line : Files.readAllLines(nonceStorePath, StandardCharsets.UTF_8)) {
                String[] parts = line.split("=", 2);
                if (parts.length == 2 && ID_SAFE.matcher(parts[0]).matches()) {
                    seenNonces.put(parts[0], Long.parseLong(parts[1]));
                }
            }
        } catch (IOException | IllegalArgumentException e) {
            // Fail closed by refusing startup with corrupted replay store.
            throw new IllegalStateException("Corrupted Sentinel replay store", e);
        }
    }

    private boolean persistNonces() {
        try {
            StringBuilder sb = new StringBuilder();
            for (Map.Entry<String, Long> e : seenNonces.entrySet()) {
                sb.append(e.getKey()).append('=').append(e.getValue()).append('\n');
            }
            Path parent = nonceStorePath.toAbsolutePath().getParent();
            if (parent != null) Files.createDirectories(parent);
            Path tmp = nonceStorePath.resolveSibling("." + nonceStorePath.getFileName() + ".tmp");
            Files.writeString(tmp, sb.toString(), StandardCharsets.UTF_8);
            try {
                Files.move(tmp, nonceStorePath, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, nonceStorePath, StandardCopyOption.REPLACE_EXISTING);
            }
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    private Decision deny(String actor, String action, String reason) {
        audit.append(System.currentTimeMillis(), actor, action, "DENY", reason);
        return new Decision(false, reason);
    }
}
