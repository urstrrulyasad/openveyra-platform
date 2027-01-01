package org.openveyra.cli;

import org.openveyra.security.AuditLedger;
import org.openveyra.security.SentinelEngine;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** Offline archive-level correlation of untrusted, operator-supplied runtime inventory. */
final class RuntimeInventoryCommand {
    private static final long MAX_ARCHIVE = 16L * 1024 * 1024;
    private static final Set<String> SNAPSHOT_FIELDS = Set.of("observedClasses", "unknownOriginClasses", "truncated", "archives");
    private static final Set<String> ENTRY_FIELDS = Set.of("sha256", "loadedClassCount");

    private RuntimeInventoryCommand() {}

    record Snapshot(long observed, long unknown, boolean truncated, Map<String, Long> archiveCounts) {
        Snapshot { archiveCounts = Map.copyOf(archiveCounts); }
    }
    record Match(String sha256, Long loadedClassCount) {}

    static Snapshot readSnapshot(Path path) throws IOException {
        Object raw = BoundedJson.readRuntimeInventory(path);
        if (!(raw instanceof Map<?, ?> snapshot) || !snapshot.keySet().equals(SNAPSHOT_FIELDS)
                || !(snapshot.get("truncated") instanceof Boolean truncated)
                || !(snapshot.get("archives") instanceof List<?> entries) || entries.size() > 256)
            throw new IOException("Invalid runtime inventory");
        long observed = count(snapshot.get("observedClasses")), unknown = count(snapshot.get("unknownOriginClasses"));
        long total = unknown;
        Map<String, Long> counts = new HashMap<>();
        for (Object entry : entries) {
            if (!(entry instanceof Map<?, ?> item) || !item.keySet().equals(ENTRY_FIELDS)
                    || !(item.get("sha256") instanceof String digest) || !digest.matches("[a-f0-9]{64}"))
                throw new IOException("Invalid runtime archive entry");
            long value = count(item.get("loadedClassCount"));
            if (value == 0 || (total += value) > observed)
                throw new IOException("Inconsistent runtime inventory counts");
            counts.merge(digest, value, Long::sum);
        }
        if (total != observed) throw new IOException("Inconsistent runtime inventory totals");
        return new Snapshot(observed, unknown, truncated, counts);
    }

    private static long count(Object value) throws IOException {
        if (!(value instanceof Long n) || n < 0 || n > 100_000)
            throw new IOException("Invalid runtime class count");
        return n;
    }

    static Match correlate(Path archive, Snapshot snapshot) throws Exception {
        if (!Files.isRegularFile(archive, LinkOption.NOFOLLOW_LINKS) || Files.size(archive) > MAX_ARCHIVE)
            throw new IOException("Missing, linked or oversized archive");
        long expected = Files.size(archive), seen = 0;
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (var stream = Files.newInputStream(archive, LinkOption.NOFOLLOW_LINKS)) {
            byte[] buffer = new byte[16_384];
            int n;
            while ((n = stream.read(buffer)) != -1) {
                seen += n;
                if (seen > MAX_ARCHIVE || seen > expected) throw new IOException("Archive changed during read");
                digest.update(buffer, 0, n);
            }
        }
        if (seen != expected || Files.size(archive) != expected)
            throw new IOException("Archive changed during read");
        String sha = HexFormat.of().formatHex(digest.digest());
        return new Match(sha, snapshot.archiveCounts().get(sha));
    }

    static int run(String[] args, PrintStream out, PrintStream err) {
        try {
            if (args.length < 2 || !"correlate".equals(args[1])) throw new IllegalArgumentException();
            Path snapshotPath = null;
            List<Path> archives = new ArrayList<>();
            boolean json = false;
            for (int i = 2; i < args.length; i++) {
                String flag = args[i];
                if ("--json".equals(flag) && !json) { json = true; continue; }
                if ((!flag.equals("--archive") && !flag.equals("--snapshot")) || i + 1 >= args.length
                        || args[i + 1].startsWith("--") || args[i + 1].isBlank()) throw new IllegalArgumentException();
                Path path = Path.of(args[++i]);
                if (flag.equals("--snapshot")) {
                    if (snapshotPath != null) throw new IllegalArgumentException();
                    snapshotPath = path;
                } else {
                    if (archives.size() >= 16) throw new IllegalArgumentException();
                    archives.add(path);
                }
            }
            if (snapshotPath == null || archives.isEmpty()) throw new IllegalArgumentException();
            var ledger = new AuditLedger();
            var sentinel = new SentinelEngine(ledger, true);
            Instant now = Instant.now();
            var token = new SentinelEngine.ScopedToken(UUID.randomUUID().toString(), "runtime-inventory",
                    Set.of(SentinelEngine.Capability.READ_SBOM), now.plusSeconds(30), UUID.randomUUID().toString(), 1);
            if (!sentinel.authorize(token, SentinelEngine.Capability.READ_SBOM, "local-runtime-inventory", now).allowed())
                throw new SecurityException("Inventory access denied");
            Snapshot snapshot = readSnapshot(snapshotPath);
            List<Match> matches = new ArrayList<>();
            for (Path archive : archives) matches.add(correlate(archive, snapshot));
            if (json) {
                StringBuilder rows = new StringBuilder("[");
                for (int i = 0; i < matches.size(); i++) {
                    if (i > 0) rows.append(',');
                    Match m = matches.get(i);
                    rows.append("{\"archiveIndex\":").append(i + 1).append(",\"sha256\":\"")
                            .append(m.sha256()).append("\",\"snapshotArchiveMatch\":").append(m.loadedClassCount() != null)
                            .append(",\"reportedLoadedClassCount\":").append(m.loadedClassCount()).append('}');
                }
                rows.append(']');
                out.printf("{\"source\":\"operator-supplied-runtime-inventory\",\"snapshotAuthenticated\":false,"
                                + "\"vulnerabilityReachabilityEstablished\":false,\"observedClasses\":%d,"
                                + "\"unknownOriginClasses\":%d,\"truncated\":%s,\"archives\":%s}%n",
                        snapshot.observed(), snapshot.unknown(), snapshot.truncated(), rows);
            } else {
                out.printf("Supplied snapshot: %d observed class origins, %d unknown, truncated=%s%n",
                        snapshot.observed(), snapshot.unknown(), snapshot.truncated());
                for (int i = 0; i < matches.size(); i++) {
                    Match m = matches.get(i);
                    out.printf("Archive #%d %s: %s%n", i + 1, m.sha256(), m.loadedClassCount() == null
                            ? "runtime loading not established" : m.loadedClassCount() + " reported class origins in matching archive");
                }
                out.println("Unauthenticated snapshot, file-level evidence only. Method reachability and exploitability are not established.");
            }
            return 0;
        } catch (Exception e) {
            err.println("Runtime inventory correlation refused. Supply a bounded inventory snapshot and 1-16 local archives.");
            return 2;
        }
    }
}
