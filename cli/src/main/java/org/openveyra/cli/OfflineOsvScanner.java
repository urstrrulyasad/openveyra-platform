package org.openveyra.cli;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/** Offline matching only: never queries a service or infers exploitability from inventory. */
final class OfflineOsvScanner {
    private static final int MAX_RESULTS = 10_000;
    private static final int MAX_RANGE_EVENTS = 512;
    private static final String ID = "[A-Za-z0-9_.:-]{1,160}";
    private static final String COORD = "[A-Za-z0-9_.+-]{1,200}";
    private static final Set<String> EVENT_FIELDS = Set.of("introduced", "fixed", "last_affected", "limit");

    record Result(String format, int advisoryCount, int knownCoordinates, int unidentifiedComponents,
                  List<String> findings, List<String> requiresReview) {
        boolean coverageComplete() { return advisoryCount > 0 && knownCoordinates > 0 && unidentifiedComponents == 0 && requiresReview.isEmpty(); }
    }
    private enum Verdict { MATCH, NO_MATCH, REVIEW }
    private record Affected(String advisory, Set<String> versions, List<Object> ranges) {}
    private record Event(String kind, String version) {}

    private OfflineOsvScanner() {}

    static Result scan(SbomScanner.Bom bom, Path file) throws IOException {
        Object raw = BoundedJson.read(file);
        if (raw instanceof Map<?, ?> root && root.containsKey("vulns")
                && (root.containsKey("format") || root.containsKey("issuedAt") || root.containsKey("expiresAt")))
            throw new IOException("Signed feed envelope requires explicit signature and key.");
        return evaluate(bom, raw);
    }

    static Result signed(SbomScanner.Bom bom, Path file, Path signature, Path key) throws IOException {
        return evaluate(bom, SignedAdvisoryFeed.verify(file, signature, key, java.time.Instant.now()));
    }

    private static Result evaluate(SbomScanner.Bom bom, Object raw) throws IOException {
        Map<String, List<Affected>> index = new LinkedHashMap<>();
        Map<String, String> exactMap = null;
        int advisoryCount = 0;
        String format = "osv";
        if (raw instanceof Map<?, ?> root && !root.containsKey("id") && !root.containsKey("vulns")
                && !root.containsKey("affected")) {
            // Previously documented flat exact-coordinate mapping, not OSV format.
            exactMap = new LinkedHashMap<>();
            format = "legacy-exact-map";
            for (var entry : root.entrySet()) {
                String ref = text(entry.getKey(), 650);
                if (!ref.matches("pkg:maven/" + COORD + "/" + COORD + "@" + COORD))
                    throw invalid();
                exactMap.put(ref, advisoryId(entry.getValue()));
            }
            advisoryCount = new LinkedHashSet<>(exactMap.values()).size();
        } else {
            List<?> entries;
            if (raw instanceof List<?> list) entries = list;
            else if (raw instanceof Map<?, ?> root && root.containsKey("vulns")) {
                if (root.containsKey("id") || root.containsKey("affected")) throw invalid();
                entries = array(root.get("vulns"));
            } else if (raw instanceof Map<?, ?>) entries = List.of(raw);
            else throw invalid();
            Set<String> advisoryIds = new LinkedHashSet<>();
            for (Object item : entries) {
                Map<?, ?> advisory = object(item);
                String id = advisoryId(advisory.get("id"));
                if (!advisoryIds.add(id)) throw new IOException("Duplicate advisory ID in supplied dataset");
                Object withdrawn = advisory.get("withdrawn");
                if (withdrawn != null) {
                    try { java.time.Instant.parse(text(withdrawn, 100)); }
                    catch (java.time.format.DateTimeParseException e) { throw invalid(); }
                    continue;
                }
                advisoryCount++;
                List<?> affected = array(advisory.get("affected"));
                for (Object aff : affected) {
                    Map<?, ?> entry = object(aff);
                    Map<?, ?> pkg = object(entry.get("package"));
                    String ecosystem = text(pkg.get("ecosystem"), 160);
                    String name = text(pkg.get("name"), 401);
                    if (!"Maven".equals(ecosystem)) continue;
                    if (!name.matches(COORD + ":" + COORD)) throw invalid();
                    Set<String> versions = new LinkedHashSet<>();
                    for (Object v : optionalArray(entry, "versions")) versions.add(text(v, 200));
                    List<Object> ranges = new ArrayList<>(optionalArray(entry, "ranges"));
                    // No version information is a review, rather than a silent clean result.
                    index.computeIfAbsent(name, ignored -> new ArrayList<>())
                            .add(new Affected(id, Set.copyOf(versions), ranges));
                }
            }
        }
        TreeSet<String> findings = new TreeSet<>(), reviews = new TreeSet<>();
        int known = 0, unknown = 0;
        long checks = 0, eventBudget = 0;
        for (SbomScanner.Component c : bom.components()) {
            if (c.group() == null || c.version() == null) { unknown++; continue; }
            known++;
            if (exactMap != null) {
                String advisory = exactMap.get(c.bomRef());
                if (advisory != null) add(findings, c.bomRef() + " -> " + advisory);
                continue;
            }
            for (Affected affected : index.getOrDefault(c.group() + ":" + c.name(), List.of())) {
                if (++checks > 1_000_000) throw new IOException("Offline advisory matching budget exceeded");
                String finding = c.bomRef() + " -> " + affected.advisory();
                if (affected.versions().contains(c.version())) { add(findings, finding); continue; }
                boolean uncertain = affected.versions().isEmpty() && affected.ranges().isEmpty();
                boolean matched = false;
                for (Object range : affected.ranges()) {
                    eventBudget += range instanceof Map<?, ?> m && m.get("events") instanceof List<?> list
                            ? Math.max(1, list.size()) : 1;
                    if (eventBudget > 200_000) throw new IOException("Offline advisory range budget exceeded");
                    Verdict v = range(c.version(), range);
                    if (v == Verdict.MATCH) matched = true;
                    if (v == Verdict.REVIEW) uncertain = true;
                }
                if (matched) add(findings, finding);
                else if (uncertain) add(reviews, finding + " (unsupported or ambiguous affected range)");
            }
        }
        // Exact or well-defined range evidence wins over uncertainty from another affected entry.
        reviews.removeIf(review -> findings.contains(review.substring(0, review.indexOf(" ("))));
        return new Result(format, advisoryCount, known, unknown, List.copyOf(findings), List.copyOf(reviews));
    }

    private static Verdict range(String version, Object raw) {
        try {
            Map<?, ?> range = object(raw);
            String type = text(range.get("type"), 32);
            Comparator<String> order = switch (type) {
                case "ECOSYSTEM" -> OsvVersionOrder::maven;
                case "SEMVER" -> OsvVersionOrder::semver;
                default -> null;
            };
            if (order == null) return Verdict.REVIEW;
            // Validate the version independently of the bounds (even an unbounded range).
            order.compare(version, version);
            List<?> rawEvents = array(range.get("events"));
            if (rawEvents.isEmpty() || rawEvents.size() > MAX_RANGE_EVENTS) return Verdict.REVIEW;
            List<Event> events = new ArrayList<>();
            boolean limitSeen = false, beforeLimit = false, introduced = false, fixed = false, last = false;
            for (Object rawEvent : rawEvents) {
                Map<?, ?> event = object(rawEvent);
                if (event.size() != 1) return Verdict.REVIEW;
                Object key = event.keySet().iterator().next();
                if (!(key instanceof String kind) || !EVENT_FIELDS.contains(kind)) return Verdict.REVIEW;
                String bound = text(event.get(key), 200);
                if (kind.equals("limit")) {
                    limitSeen = true;
                    if (bound.equals("*") || order.compare(version, bound) < 0) beforeLimit = true;
                    continue;
                }
                if (kind.equals("introduced")) introduced = true;
                if (kind.equals("fixed")) fixed = true;
                if (kind.equals("last_affected")) last = true;
                if (!(kind.equals("introduced") && bound.equals("0"))) order.compare(bound, bound);
                events.add(new Event(kind, bound));
            }
            if (!introduced || (fixed && last)) return Verdict.REVIEW;
            // OSV permits unsorted events. "introduced":"0" is an unbounded lower sentinel.
            Comparator<Event> eventOrder = (a, b) -> {
                boolean az = a.kind().equals("introduced") && a.version().equals("0");
                boolean bz = b.kind().equals("introduced") && b.version().equals("0");
                return az || bz ? (az == bz ? 0 : az ? -1 : 1) : order.compare(a.version(), b.version());
            };
            events.sort(eventOrder);
            boolean active = false;
            Event previous = null;
            for (Event e : events) {
                if (previous != null && eventOrder.compare(previous, e) == 0) return Verdict.REVIEW;
                if (e.kind().equals("introduced")) {
                    if (active) return Verdict.REVIEW;
                    active = true;
                } else {
                    if (!active) return Verdict.REVIEW;
                    active = false;
                }
                previous = e;
            }
            if (limitSeen && !beforeLimit) return Verdict.NO_MATCH;
            boolean affected = false;
            for (Event e : events) {
                boolean zero = e.kind().equals("introduced") && e.version().equals("0");
                int cmp = zero ? 1 : order.compare(version, e.version());
                if (e.kind().equals("introduced") && cmp >= 0) affected = true;
                else if (e.kind().equals("fixed") && cmp >= 0) affected = false;
                else if (e.kind().equals("last_affected") && cmp > 0) affected = false;
            }
            return affected ? Verdict.MATCH : Verdict.NO_MATCH;
        } catch (IOException | IllegalArgumentException e) {
            return Verdict.REVIEW;
        }
    }

    private static void add(Set<String> set, String value) throws IOException {
        set.add(value);
        if (set.size() > MAX_RESULTS) throw new IOException("Offline advisory result limit exceeded");
    }

    private static Map<?, ?> object(Object value) throws IOException {
        if (value instanceof Map<?, ?> map) return map;
        throw invalid();
    }
    private static List<?> array(Object value) throws IOException {
        if (value instanceof List<?> list) return list;
        throw invalid();
    }
    private static List<?> optionalArray(Map<?, ?> object, String key) throws IOException {
        return object.containsKey(key) ? array(object.get(key)) : List.of();
    }
    private static String text(Object value, int max) throws IOException {
        if (value instanceof String s && !s.isBlank() && s.length() <= max
                && s.codePoints().noneMatch(Character::isISOControl)) return s;
        throw invalid();
    }
    private static String advisoryId(Object value) throws IOException {
        String id = text(value, 160);
        if (!id.matches(ID)) throw invalid();
        return id;
    }
    private static IOException invalid() { return new IOException("Invalid offline advisory structure"); }
}
