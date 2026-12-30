package org.openveyra.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;

/**
 * Append-only, tamper-evident SHA-256 hash-chained audit ledger.
 * Detects modification, deletion, or reordering of any recorded entry.
 * External anchoring of headHash is supported for high-assurance deployments.
 */
public final class AuditLedger {
    public static final String GENESIS_HASH = "0".repeat(64);

    public record Entry(
            long seq,
            long timestampEpochMs,
            String actor,
            String action,
            String decision,
            String detail,
            String prevHash,
            String entryHash
    ) {}

    private final List<Entry> entries = new ArrayList<>();
    private String headHash = GENESIS_HASH;
    private long nextSeq = 1;

    public synchronized Entry append(long timestampEpochMs, String actor, String action, String decision, String detail) {
        String safeActor = sanitize(actor, 64);
        String safeAction = sanitize(action, 64);
        String safeDecision = sanitize(decision, 32);
        String safeDetail = sanitize(detail, 256);
        String prev = headHash;
        long seq = nextSeq++;
        String hash = computeHash(seq, timestampEpochMs, safeActor, safeAction, safeDecision, safeDetail, prev);
        Entry entry = new Entry(seq, timestampEpochMs, safeActor, safeAction, safeDecision, safeDetail, prev, hash);
        entries.add(entry);
        headHash = hash;
        return entry;
    }

    public synchronized String headHash() {
        return headHash;
    }

    public synchronized List<Entry> snapshot() {
        return Collections.unmodifiableList(new ArrayList<>(entries));
    }

    public synchronized boolean verifyIntegrity() {
        return verifyChain(entries);
    }

    public static boolean verifyChain(List<Entry> chain) {
        String expectedPrev = GENESIS_HASH;
        long expectedSeq = 1;
        for (Entry e : chain) {
            if (e.seq() != expectedSeq++ || !Objects.equals(e.prevHash(), expectedPrev)) {
                return false;
            }
            String recalculated = computeHash(
                    e.seq(), e.timestampEpochMs(), e.actor(), e.action(), e.decision(), e.detail(), e.prevHash());
            if (!MessageDigest.isEqual(
                    recalculated.getBytes(StandardCharsets.UTF_8),
                    e.entryHash().getBytes(StandardCharsets.UTF_8))) {
                return false;
            }
            expectedPrev = e.entryHash();
        }
        return true;
    }

    private static String computeHash(long seq, long ts, String actor, String action, String decision, String detail, String prev) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            String canonical = seq + "|" + ts + "|" + actor + "|" + action + "|" + decision + "|" + detail + "|" + prev;
            return HexFormat.of().formatHex(md.digest(canonical.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String sanitize(String input, int maxLen) {
        if (input == null) {
            return "";
        }
        String cleaned = input.replaceAll("[\\r\\n\\t|]", "_");
        return cleaned.length() > maxLen ? cleaned.substring(0, maxLen) : cleaned;
    }
}
