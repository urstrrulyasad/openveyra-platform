package org.openveyra.cli;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/** Deterministic archive-only dependency and migration advice from the bounded SBOM pass. */
final class ArchiveDiagnostics {
    private ArchiveDiagnostics() {}

    record Dependencies(int knownCoordinates, int unidentifiedComponents, int conflicts,
                        List<String> conflictCoordinates, boolean truncated) {}
    record Migration(int target, int baseHeaders, int newerHeaders, int previewHeaders,
                     int versionedOrModuleHeaders, int invalidHeaders, int highestBaseMajor,
                     String outcome) {}

    static Dependencies dependencies(SbomScanner.Bom bom) {
        Map<String, Set<String>> versions = new TreeMap<>();
        int known = 0, unknown = 0;
        for (var component : bom.components()) {
            if (component.group() == null || component.version() == null) {
                unknown++;
                continue;
            }
            known++;
            versions.computeIfAbsent(component.group() + ":" + component.name(), x -> new TreeSet<>())
                    .add(component.version());
        }
        List<String> conflicts = new ArrayList<>();
        int count = 0;
        for (var entry : versions.entrySet()) {
            if (entry.getValue().size() > 1) {
                count++;
                // Cap human and JSON output, even for a fixture with many coordinates.
                if (conflicts.size() < 100) conflicts.add(entry.getKey());
            }
        }
        return new Dependencies(known, unknown, count, List.copyOf(conflicts), count > conflicts.size());
    }

    static Migration migration(SbomScanner.Bom bom, int target) {
        if (!Set.of(8, 11, 17, 21, 25).contains(target))
            throw new IllegalArgumentException("Unsupported target JDK");
        var headers = bom.classInventory();
        int base = 0, newer = 0, previews = 0, highest = 0;
        for (var entry : headers.baseMajors().entrySet()) {
            int major = entry.getKey(), count = entry.getValue();
            base += count;
            if (major > target + 44) newer += count;
            highest = Math.max(highest, major);
        }
        for (int count : headers.previewMajors().values()) previews += count;
        String outcome = newer > 0 ? "newer-base-class-headers"
                : base == 0 || previews > 0 || headers.invalidHeaders() > 0 || headers.versionedHeaders() > 0
                   || !bom.warnings().isEmpty() ? "manual-review-required" : "base-class-headers-within-target";
        return new Migration(target, base, newer, previews, headers.versionedHeaders(), headers.invalidHeaders(), highest, outcome);
    }
}
