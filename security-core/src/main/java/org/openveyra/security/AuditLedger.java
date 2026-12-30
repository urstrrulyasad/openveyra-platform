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
 * Detects modification, deletion, reordering, and trailing truncation when verified
 * against an anchored (expectedCount, expectedHeadHash).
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

    public record Anchor(long count, String headHash) {}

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

    public synchronized Anchor anchor() {
        return new Anchor(entries.size(), headHash);
    }

    public synchronized List<Entry> snapshot() {
        return Collections.unmodifiableList(new ArrayList<>(entries));
    }

    public synchronized boolean verifyIntegrity() {
        return verifyChain(entries);
    }

    public synchronized boolean verifyAgainstAnchor(Anchor expected) {
        if (expected == null) {
            return false;
        }
        return verifyChain(entries, expected.count(), expected.headHash());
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

    /** Verifies both chain linkage and absence of trailing truncation against an external anchor. */
    public static boolean verifyChain(List<Entry> chain, long expectedCount, String expectedHeadHash) {
        if (chain.size() != expectedCount || expectedHeadHash == null) {
            return false;
        }
        if (!verifyChain(chain)) {
            return false;
        }
        String actualHead = chain.isEmpty() ? GENESIS_HASH : chain.get(chain.size() - 1).entryHash();
        return MessageDigest.isEqual(
                actualHead.getBytes(StandardCharsets.UTF_8),
                expectedHeadHash.getBytes(StandardCharsets.UTF_8));
    }

    private static String computeHash(long seq, long ts, String actor, String action, String decision, String detail, String prev) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            // Length-prefixed encoding prevents delimiter collision ambiguity.
            String canonical = lp(Long.toString(seq)) + lp(Long.toString(ts))
                    + lp(actor) + lp(action) + lp(decision) + lp(detail) + lp(prev);
            return HexFormat.of().formatHex(md.digest(canonical.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String lp(String s) {
        String v = s == null ? "" : s;
        return v.length() + ":" + v + ";";
    }

    private static String sanitize(String input, int maxLen) {
        if (input == null) {
            return "";
        }
        String cleaned = input.replaceAll("[\\r\\n\\t]", "_");
        return cleaned.length() > maxLen ? cleaned.substring(0, maxLen) : cleaned;
    }
}
