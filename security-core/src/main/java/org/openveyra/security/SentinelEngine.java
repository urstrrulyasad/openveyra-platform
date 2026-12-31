package org.openveyra.security;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

/**
 * Deterministic default-deny capability gate for trusted management adapters.
 * Tokens are internal Java values, not a wire credential: never deserialize a
 * token supplied by a model, extension, HTTP client or untrusted worker.
 */
public final class SentinelEngine {
    public enum Capability {
        READ_TELEMETRY, READ_SBOM, RUN_JFR_CAPTURE, PROPOSE_TUNING,
        INVOKE_LOCAL_AI, INVOKE_EXTERNAL_AI
    }
    public static final Set<String> FORBIDDEN_ACTIONS = Set.of(
        "DISABLE_SENTINEL", "MODIFY_PERMISSIONS", "READ_RAW_CREDENTIALS",
        "MODIFY_BINARIES", "DELETE_AUDIT", "BYPASS_LICENSE", "EXEC_SHELL",
        "EXECUTE_FINANCIAL_TX", "MODIFY_BANKING_DATA");

    public record ScopedToken(String tokenId, String agentId, Set<Capability> capabilities,
                              Instant expiresAt, String nonce, int maxCalls) {
        public ScopedToken {
            capabilities = capabilities == null ? Set.of() : Set.copyOf(capabilities);
        }
    }
    public record Decision(boolean allowed, String reason) {}
    private record Budget(int used, long expiryMs, String scopeHash) {}

    private static final Pattern ID_SAFE = Pattern.compile("[a-zA-Z0-9_.:-]{1,64}");
    private static final int MAX_RECORDS = 10_000;
    private static final long MAX_STORE_BYTES = 4L * 1024 * 1024;
    private static final long MAX_TTL_MS = 24 * 60 * 60_000L;
    private static final String STORE_HEADER = "OPENVEYRA_SENTINEL_2";
    private final AuditLedger audit;
    private final boolean bankingMode;
    private final Path storePath;
    private final AtomicBoolean killSwitch = new AtomicBoolean(false);
    private final Map<String, Long> seenNonces = new HashMap<>();
    private final Map<String, Budget> budgets = new HashMap<>();
    private final Set<String> revokedTokenIds = new HashSet<>();
    private final Set<String> quarantinedAgents = new HashSet<>();
    private long lastObservedMs;
    private boolean storeEstablished, storeFailed;

    public SentinelEngine(AuditLedger audit, boolean bankingMode) {
        this(audit, bankingMode, null);
    }

    public SentinelEngine(AuditLedger audit, boolean bankingMode, Path nonceStorePath) {
        this.audit = Objects.requireNonNull(audit);
        this.bankingMode = bankingMode;
        this.storePath = nonceStorePath == null ? null : nonceStorePath.toAbsolutePath().normalize();
        if (storePath != null) {
            try { loadState(); }
            catch (IOException | RuntimeException e) {
                throw new IllegalStateException("Corrupt or unsupported Sentinel state", e);
            }
        }
    }

    public synchronized void activateKillSwitch(String operator, String reason) {
        changeState(operator, "KILL_SWITCH", () -> killSwitch.set(true));
    }
    public boolean isKillSwitchActive() { return killSwitch.get(); }

    public synchronized void revokeToken(String tokenId, String operator, String reason) {
        if (!safe(tokenId)) throw new IllegalArgumentException("Invalid token identity");
        changeState(operator, "REVOKE_TOKEN", () -> {
            if (revokedTokenIds.size() >= MAX_RECORDS && !revokedTokenIds.contains(tokenId))
                throw new IllegalStateException("Revocation limit reached");
            revokedTokenIds.add(tokenId);
        });
    }

    public synchronized void quarantineAgent(String agentId, String operator, String reason) {
        if (!safe(agentId)) throw new IllegalArgumentException("Invalid agent identity");
        changeState(operator, "QUARANTINE_AGENT", () -> {
            if (quarantinedAgents.size() >= MAX_RECORDS && !quarantinedAgents.contains(agentId))
                throw new IllegalStateException("Quarantine limit reached");
            quarantinedAgents.add(agentId);
        });
    }
    public synchronized boolean isQuarantined(String agentId) { return quarantinedAgents.contains(agentId); }

    /**
     * Deprecated: issuing an independently usable child token would lose
     * the parent revocation and budget binding. Until a trusted cross-agent
     * issuer/lineage store exists, orchestration uses authorizeStep instead.
     */
    @Deprecated
    public ScopedToken delegate(ScopedToken parent, String childTokenId, String childAgentId,
                                Set<Capability> requestedCaps, Instant childExpiry, String childNonce, int childMaxCalls) {
        throw new SecurityException("Independent cross-agent delegation unavailable; use parent-bound step authorization");
    }

    /** Authorize a unique trusted workflow attempt using the original token's identity, scope and total budget. */
    public synchronized Decision authorizeStep(ScopedToken parent, Capability requested, String target,
                                               String operationId, Instant now) {
        if (!validIdentity(parent) || !safe(operationId))
            return deny("unknown", "FLOW_STEP", "invalid parent or operation identity");
        String derivedNonce = hash("OpenVeyra/FlowStep/v1\u0000" + parent.nonce() + "\u0000" + operationId);
        return authorize(new ScopedToken(parent.tokenId(), parent.agentId(), parent.capabilities(),
            parent.expiresAt(), derivedNonce, parent.maxCalls()), requested, target, now);
    }

    public synchronized Decision authorize(ScopedToken token, Capability requested, String target, Instant now) {
        if (storeFailed) return deny("global", "AUTHORIZATION", "persistent state unavailable");
        if (storePath == null) return authorizeLocked(token, requested, target, now);
        try (FileChannel channel = lockChannel(); FileLock lock = channel.tryLock()) {
            if (lock == null) return deny("global", "AUTHORIZATION", "persistent state busy");
            loadState();
            return authorizeLocked(token, requested, target, now);
        } catch (java.nio.channels.OverlappingFileLockException e) {
            return deny("global", "AUTHORIZATION", "persistent state busy");
        } catch (IOException | RuntimeException e) {
            storeFailed = true;
            killSwitch.set(true);
            return deny("global", "AUTHORIZATION", "persistent state unavailable");
        }
    }

    private Decision authorizeLocked(ScopedToken token, Capability requested, String target, Instant now) {
        String action = requested == null ? "UNKNOWN_ACTION" : requested.name();
        if (killSwitch.get()) return deny("global", action, "emergency AI kill switch active");
        if (!validIdentity(token) || requested == null || now == null)
            return deny("unknown", action, "invalid token or identity");
        String actor = token.agentId();
        if (quarantinedAgents.contains(actor)) return deny(actor, action, "agent quarantined");
        if (revokedTokenIds.contains(token.tokenId())) return deny(actor, action, "token revoked");
        if (target != null && !safe(target)) return deny(actor, action, "invalid target argument");
        long cutoff, expiry;
        try {
            cutoff = now.toEpochMilli();
            expiry = token.expiresAt().toEpochMilli();
        } catch (RuntimeException e) { return deny(actor, action, "invalid token timestamps"); }
        if (cutoff <= 0 || cutoff < lastObservedMs)
            return deny(actor, action, "clock rollback or invalid time");
        if (expiry <= cutoff || expiry - cutoff > MAX_TTL_MS)
            return deny(actor, action, "token expired or outside validity budget");
        if (bankingMode && requested == Capability.INVOKE_EXTERNAL_AI)
            return deny(actor, action, "blocked by Banking Mode: external AI disabled");
        if (!token.capabilities().contains(requested))
            return deny(actor, action, "default-deny: capability not granted");

        seenNonces.entrySet().removeIf(e -> e.getValue() <= cutoff);
        budgets.entrySet().removeIf(e -> e.getValue().expiryMs() <= cutoff);
        if (seenNonces.containsKey(token.nonce())) return deny(actor, action, "replay detected");
        String scope = hash(actor + "\u0000" + expiry + "\u0000" + token.maxCalls() + "\u0000"
            + token.capabilities().stream().map(Enum::name).sorted().reduce("", (a,b) -> a+";"+b));
        Budget prior = budgets.get(token.tokenId());
        if (prior != null && !prior.scopeHash().equals(scope))
            return deny(actor, action, "token identity scope changed");
        int used = prior == null ? 0 : prior.used();
        if (used >= token.maxCalls()) return deny(actor, action, "execution budget exhausted");
        if (seenNonces.size() >= MAX_RECORDS || (prior == null && budgets.size() >= MAX_RECORDS))
            return deny(actor, action, "sentinel state capacity reached");
        seenNonces.put(token.nonce(), expiry);
        budgets.put(token.tokenId(), new Budget(used+1, expiry, scope));
        lastObservedMs = cutoff;
        if (storePath != null) {
            try { persistState(); }
            catch (IOException | RuntimeException e) {
                storeFailed = true;
                killSwitch.set(true);
                return deny(actor, action, "persistent state write failed");
            }
        }
        audit.append(cutoff, actor, action, "ALLOW", "target=" + (target == null ? "none" : target));
        return new Decision(true, "authorized");
    }

    public Decision authorizeActionName(ScopedToken token, String rawAction, String target, Instant now) {
        String action = rawAction == null || rawAction.length() > 64 ? "" : rawAction.trim().toUpperCase(Locale.ROOT);
        String actor = token != null && safe(token.agentId()) ? token.agentId() : "unknown";
        if (FORBIDDEN_ACTIONS.contains(action)) return deny(actor, action, "action explicitly forbidden");
        try { return authorize(token, Capability.valueOf(action), target, now); }
        catch (IllegalArgumentException e) { return deny(actor, "UNKNOWN_ACTION", "default-deny: unknown action"); }
    }

    private void changeState(String operator, String operation, Runnable change) {
        try {
            if (storeFailed) throw new IOException("Persistent state unavailable");
            if (storePath == null) change.run();
            else {
                try (FileChannel channel = lockChannel(); FileLock lock = channel.tryLock()) {
                    if (lock == null) throw new IOException("State busy");
                    loadState();
                    change.run();
                    persistState();
                }
            }
            audit.append(System.currentTimeMillis(), safe(operator) ? operator : "operator", operation, "APPLIED", "operator request");
        } catch (IOException | RuntimeException e) {
            // A failed administrative revocation or emergency stop cannot leave authorization available.
            storeFailed = true;
            killSwitch.set(true);
            audit.append(System.currentTimeMillis(), "operator", operation, "FAIL_CLOSED", "state update failed");
            throw new IllegalStateException("Sentinel administrative state update failed", e);
        }
    }

    private FileChannel lockChannel() throws IOException {
        Path parent = storePath.getParent();
        if (parent == null) throw new IOException("Missing state directory");
        Files.createDirectories(parent);
        if (!Files.isDirectory(parent, LinkOption.NOFOLLOW_LINKS)) throw new IOException("Invalid state directory");
        return FileChannel.open(storePath.resolveSibling(storePath.getFileName()+".lock"),
            StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
    }

    private void loadState() throws IOException {
        if (!Files.exists(storePath, LinkOption.NOFOLLOW_LINKS)) {
            if (storeEstablished) throw new IOException("Previously observed state disappeared");
            return;
        }
        if (!Files.isRegularFile(storePath, LinkOption.NOFOLLOW_LINKS) || Files.size(storePath) > MAX_STORE_BYTES)
            throw new IOException("Invalid state file");
        var lines = Files.readAllLines(storePath, StandardCharsets.UTF_8);
        if (lines.size() < 4 || !STORE_HEADER.equals(lines.get(0)))
            throw new IOException("Unsupported state format");
        String digest = lines.get(lines.size()-1);
        String unsigned = String.join("\n", lines.subList(0, lines.size()-1)) + "\n";
        if (!digest.equals("D|" + hash(unsigned))) throw new IOException("State checksum mismatch");
        String[] high = lines.get(1).split("\\|", -1), kill = lines.get(2).split("\\|", -1);
        if (high.length != 2 || !"H".equals(high[0]) || kill.length != 2 || !"K".equals(kill[0])
                || !("0".equals(kill[1]) || "1".equals(kill[1]))) throw new IOException("Bad state metadata");
        long observed = Long.parseLong(high[1]);
        if (observed < lastObservedMs || observed < 0) throw new IOException("State clock rollback");
        Map<String, Long> nonces = new HashMap<>();
        Map<String, Budget> loadedBudgets = new HashMap<>();
        Set<String> revoked = new HashSet<>(), quarantined = new HashSet<>();
        for (int i=3; i<lines.size()-1; i++) {
            String[] p = lines.get(i).split("\\|", -1);
            if (p.length < 2 || !safe(p[1])) throw new IOException("Malformed state entry");
            switch (p[0]) {
                case "N" -> {
                    if (p.length != 3 || nonces.size() >= MAX_RECORDS) throw new IOException("Invalid nonce");
                    long expiry = Long.parseLong(p[2]);
                    if (expiry <= 0 || nonces.putIfAbsent(p[1], expiry) != null) throw new IOException("Invalid nonce");
                }
                case "B" -> {
                    if (p.length != 5 || loadedBudgets.size() >= MAX_RECORDS) throw new IOException("Invalid budget");
                    int used = Integer.parseInt(p[2]); long expiry = Long.parseLong(p[3]);
                    if (used <= 0 || used > MAX_RECORDS || expiry <= 0 || !p[4].matches("[0-9a-f]{64}")
                            || loadedBudgets.putIfAbsent(p[1], new Budget(used,expiry,p[4])) != null)
                        throw new IOException("Invalid budget");
                }
                case "R", "Q" -> {
                    Set<String> target = "R".equals(p[0]) ? revoked : quarantined;
                    if (p.length != 2 || target.size() >= MAX_RECORDS || !target.add(p[1]))
                        throw new IOException("Invalid revocation state");
                }
                default -> throw new IOException("Unknown state entry");
            }
        }
        seenNonces.clear(); seenNonces.putAll(nonces);
        budgets.clear(); budgets.putAll(loadedBudgets);
        revokedTokenIds.clear(); revokedTokenIds.addAll(revoked);
        quarantinedAgents.clear(); quarantinedAgents.addAll(quarantined);
        lastObservedMs = observed;
        killSwitch.set(killSwitch.get() || "1".equals(kill[1]));
        storeEstablished = true;
    }

    private void persistState() throws IOException {
        StringBuilder text = new StringBuilder(STORE_HEADER).append('\n').append("H|").append(lastObservedMs)
            .append('\n').append("K|").append(killSwitch.get() ? '1' : '0').append('\n');
        new TreeMap<>(seenNonces).forEach((id,exp) -> text.append("N|").append(id).append('|').append(exp).append('\n'));
        new TreeMap<>(budgets).forEach((id,b) -> text.append("B|").append(id).append('|').append(b.used())
            .append('|').append(b.expiryMs()).append('|').append(b.scopeHash()).append('\n'));
        for (String id : new TreeSet<>(revokedTokenIds)) text.append("R|").append(id).append('\n');
        for (String id : new TreeSet<>(quarantinedAgents)) text.append("Q|").append(id).append('\n');
        String checksum = hash(text.toString());
        text.append("D|").append(checksum).append('\n');
        if (text.length() > MAX_STORE_BYTES) throw new IOException("State too large");
        Path temp = Files.createTempFile(storePath.getParent(), ".sentinel-", ".tmp");
        try {
            Files.writeString(temp, text, StandardCharsets.UTF_8, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING);
            try (FileChannel file = FileChannel.open(temp, StandardOpenOption.WRITE)) { file.force(true); }
            Files.move(temp, storePath, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            storeEstablished = true;
        } finally { Files.deleteIfExists(temp); }
    }

    private static boolean safe(String s) { return s != null && ID_SAFE.matcher(s).matches(); }
    private static boolean validIdentity(ScopedToken t) {
        return t != null && safe(t.tokenId()) && safe(t.agentId()) && safe(t.nonce())
            && t.expiresAt() != null && t.maxCalls() > 0 && t.maxCalls() <= MAX_RECORDS;
    }
    private static String hash(String text) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8))); }
        catch (Exception e) { throw new IllegalStateException(e); }
    }
    private Decision deny(String actor, String action, String reason) {
        audit.append(System.currentTimeMillis(), actor, action, "DENY", reason);
        return new Decision(false, reason);
    }
}
