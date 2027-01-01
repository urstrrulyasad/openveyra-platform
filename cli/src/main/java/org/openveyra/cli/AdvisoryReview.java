package org.openveyra.cli;

import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/** Untrusted operator review annotations; these never alter matching or risk decisions. */
final class AdvisoryReview {
    private static final int MAX_REVIEWS = 10_000;
    private static final int EXPIRING_DAYS = 30;
    private static final String COORD = "[A-Za-z0-9_.+-]{1,200}";
    private static final Set<String> FIELDS = Set.of("advisory", "component", "version", "decision", "reason", "expires");
    private record Review(String reason, LocalDate expires) {}

    private AdvisoryReview() {}

    static String report(OfflineOsvScanner.Result scan, Path file, LocalDate today) throws IOException {
        return report(scan, file, today, false);
    }

    static String report(OfflineOsvScanner.Result scan, Path file, LocalDate today, boolean authenticated) throws IOException {
        Map<String, Review> provided = file == null ? Map.of() : load(file);
        Map<String, String> items = new TreeMap<>();
        for (String finding : scan.findings()) items.put(finding, "matched");
        for (String review : scan.requiresReview()) items.put(review.substring(0, review.indexOf(" (")), "range-review");
        List<String> rows = new ArrayList<>();
        int expired = 0, expiring = 0, active = 0, unmatched = 0;
        for (var item : items.entrySet()) {
            String key = item.getKey();
            Review review = provided.get(key);
            String reviewStatus = "unreviewed";
            if (review != null) {
                reviewStatus = status(review, today);
                if (reviewStatus.equals("expired")) expired++;
                else if (reviewStatus.equals("expiring")) expiring++;
                else active++;
            }
            int split = key.indexOf(" -> ");
            rows.add("{\"component\":" + q(key.substring(0, split)) + ",\"advisory\":" + q(key.substring(split + 4))
                    + ",\"matchEvidence\":" + q(item.getValue()) + ",\"vexStatus\":\"under_investigation\""
                    + ",\"reviewStatus\":" + q(reviewStatus)
                    + (review == null ? "" : ",\"reviewDecision\":\"false_positive\",\"reviewReason\":" + q(review.reason())
                    + ",\"expires\":" + q(review.expires().toString())) + "}");
        }
        List<String> unmatchedRows = new ArrayList<>();
        for (var entry : provided.entrySet()) {
            if (items.containsKey(entry.getKey())) continue;
            unmatched++;
            int split = entry.getKey().indexOf(" -> ");
            unmatchedRows.add("{\"component\":" + q(entry.getKey().substring(0, split))
                    + ",\"advisory\":" + q(entry.getKey().substring(split + 4))
                    + ",\"reviewStatus\":" + q(status(entry.getValue(), today))
                    + ",\"expires\":" + q(entry.getValue().expires().toString()) + "}");
        }
        return "{\"reviewFileLoaded\":" + (file != null) + ",\"asOfDateUtc\":" + q(today.toString())
                + ",\"expiringWithinDays\":" + EXPIRING_DAYS
                + ",\"advisoryAuthenticityVerified\":" + authenticated + ",\"reviewAuthenticityVerified\":false"
                + ",\"activeCount\":" + active + ",\"expiringCount\":" + expiring + ",\"expiredCount\":" + expired
                + ",\"unmatchedReviewCount\":" + unmatched
                + ",\"statusItems\":[" + String.join(",", rows) + "],\"unmatchedReviews\":[" + String.join(",", unmatchedRows) + "]"
                + ",\"note\":\"VEX status preview only; no exploitability or not-affected determination. Local reviews are unverified annotations and never suppress findings or range-review items. Obtain a trusted current advisory feed and verify remediation before changing dependencies.\"}";
    }

    private static String status(Review review, LocalDate today) {
        if (review.expires().isBefore(today)) return "expired";
        if (!review.expires().isAfter(today.plusDays(EXPIRING_DAYS))) return "expiring";
        return "active";
    }

    private static Map<String, Review> load(Path file) throws IOException {
        if (!(BoundedJson.read(file) instanceof List<?> list) || list.size() > MAX_REVIEWS) throw invalid();
        Map<String, Review> result = new TreeMap<>();
        for (Object value : list) {
            if (!(value instanceof Map<?, ?> map) || !map.keySet().equals(FIELDS)) throw invalid();
            String id = text(map.get("advisory"), 160);
            String component = text(map.get("component"), 410);
            String version = text(map.get("version"), 200);
            String reason = text(map.get("reason"), 1000);
            String expiry = text(map.get("expires"), 10);
            if (!id.matches("[A-Za-z0-9_.:-]{1,160}") || !component.matches(COORD + ":" + COORD)
                    || !version.matches(COORD) || !"false_positive".equals(map.get("decision"))
                    || !expiry.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}")) throw invalid();
            LocalDate expires;
            try { expires = LocalDate.parse(expiry); } catch (DateTimeParseException e) { throw invalid(); }
            if (result.putIfAbsent("pkg:maven/" + component.replace(':', '/') + "@" + version + " -> " + id, new Review(reason, expires)) != null)
                throw new IOException("Duplicate offline review decision");
        }
        return result;
    }

    private static String text(Object value, int max) throws IOException {
        if (value instanceof String s && !s.isBlank() && s.length() <= max
                && s.codePoints().noneMatch(c -> Character.isISOControl(c) || Character.getType(c) == Character.FORMAT)) return s;
        throw invalid();
    }
    private static IOException invalid() { return new IOException("Invalid offline review structure"); }
    private static String q(String text) { return "\"" + SbomScanner.esc(text) + "\""; }
}
