package org.openveyra.cli;

import org.openveyra.security.AuditLedger;
import org.openveyra.security.SentinelEngine;
import org.openveyra.security.SentinelEngine.Capability;
import org.openveyra.security.SentinelEngine.ScopedToken;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;

/** Offline comparison of operator-supplied experiments. No JVM attachment or configuration writes. */
final class TuningComparison {
    private static final Set<String> FIELDS = Set.of("format", "workload", "jdk", "change",
            "memoryBudgetMiB", "maxP99Micros", "maxErrorPpm", "baseline", "candidate");
    private static final Set<String> METRICS = Set.of("throughput", "p99Micros", "errorPpm", "rssMiB");
    private static final String ROLLBACK = "Retain the prior configuration. If already applied, restore the prior"
            + " image, flags and logging settings via your approved procedure and recheck health and service budgets.";

    private TuningComparison() {}

    static int run(String[] args, PrintStream out, PrintStream err) {
        if (args.length != 3 && !(args.length == 4 && "--json".equals(args[3]))
                || args[2].isBlank() || args[2].startsWith("--")) {
            err.println("Expected optimize --compare <experiment.json> [--json]");
            return 2;
        }
        try {
            // This one-use local capability permits proposing, never approving or applying.
            var now = Instant.now();
            var token = new ScopedToken(UUID.randomUUID().toString(), "local-tuning",
                    Set.of(Capability.PROPOSE_TUNING), now.plusSeconds(30), UUID.randomUUID().toString(), 1);
            var review = compare(BoundedJson.readRuntimeInventory(Path.of(args[2])),
                    new SentinelEngine(new AuditLedger(), true), token, Instant.now());
            out.println(args.length == 4 ? review.json() : review.text());
            return review.decision == Decision.REVIEW_REQUIRED ? 0 : 3;
        } catch (IOException | RuntimeException denied) {
            err.println("Comparison refused. Check the local experiment schema, measurements and proposal permission.");
            return 2;
        }
    }

    enum Decision { ROLLBACK_RECOMMENDED, INCONCLUSIVE_BASELINE, NO_CLEAR_GAIN, REVIEW_REQUIRED }
    enum Change { HEAP_LIMIT, COLLECTOR, UNIFIED_LOGGING }

    record Review(Change change, int jdk, int pairs, int throughputWins, int latencyWins,
                  Set<String> reasons, Decision decision) {
        String activation() {
            return change == Change.UNIFIED_LOGGING ? "DYNAMIC_IF_SUPPORTED" : "RESTART_REQUIRED";
        }
        String json() {
            // Only enums, fixed reason codes and measured counts; no user-supplied strings.
            var codes = new StringJoiner(",", "[", "]");
            for (var reason : reasons) codes.add("\"" + reason + "\"");
            return "{\"format\":\"openveyra.tuning-review.v1\",\"decision\":\"" + decision
                    + "\",\"change\":\"" + change + "\",\"activation\":\"" + activation()
                    + "\",\"jdk\":" + jdk + ",\"pairs\":" + pairs + ",\"throughputWins\":" + throughputWins
                    + ",\"latencyWins\":" + latencyWins + ",\"reasons\":" + codes
                    + ",\"approved\":false,\"autoMutation\":false,\"rollback\":\"" + ROLLBACK + "\"}";
        }
        String text() {
            return decision + " | JDK " + jdk + " | " + change + " | " + activation()
                    + "\nPairs: " + pairs + "; throughput wins: " + throughputWins + "; p99 wins: " + latencyWins
                    + "\nReasons: " + String.join(", ", reasons)
                    + "\nAdvisory only. No authorization to deploy; no settings changed.\n" + ROLLBACK;
        }
    }

    private record Run(long throughput, long latency, long errors, long memory) {
        static Run parse(Object value) {
            if (!(value instanceof Map<?,?> row) || !row.keySet().equals(METRICS)) throw invalid();
            return new Run(number(row, "throughput", 1, 1_000_000_000),
                    number(row, "p99Micros", 1, 1_000_000_000),
                    number(row, "errorPpm", 0, 1_000_000), number(row, "rssMiB", 1, 16_777_216));
        }
    }

    private static long number(Map<?,?> row, String key, long min, long max) {
        if (!(row.get(key) instanceof Long v) || v < min || v > max) throw invalid();
        return v;
    }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("Invalid tuning experiment");
    }

    static Review compare(Object data, SentinelEngine sentinel, ScopedToken token, Instant now) {
        if (!(data instanceof Map<?,?> root) || !root.keySet().equals(FIELDS)
                || !"openveyra.tuning.v1".equals(root.get("format"))
                || !(root.get("workload") instanceof String label) || !label.matches("[A-Za-z0-9][A-Za-z0-9_.-]{0,47}")
                || !(root.get("change") instanceof String kind)
                || !(root.get("baseline") instanceof List<?> baseline)
                || !(root.get("candidate") instanceof List<?> candidate)
                || baseline.size() != candidate.size() || baseline.size() < 3 || baseline.size() > 20)
            throw invalid();
        var change = Change.valueOf(kind);
        int jdk = (int) number(root, "jdk", 8, 25);
        if (!Set.of(8,11,17,21,25).contains(jdk) || jdk == 8 && change == Change.UNIFIED_LOGGING) throw invalid();
        long memory = number(root, "memoryBudgetMiB", 1, 16_777_216);
        long latency = number(root, "maxP99Micros", 1, 1_000_000_000);
        long errors = number(root, "maxErrorPpm", 0, 1_000_000);
        if (!sentinel.authorize(token, Capability.PROPOSE_TUNING, "offline-experiment", now).allowed())
            throw new SecurityException("Proposal denied");

        var reasons = new TreeSet<String>();
        int throughputWins = 0, latencyWins = 0;
        boolean baselineOutsideBudget = false;
        for (int i = 0; i < baseline.size(); i++) {
            Run before = Run.parse(baseline.get(i)), after = Run.parse(candidate.get(i));
            baselineOutsideBudget |= before.memory > memory || before.latency > latency || before.errors > errors;
            if (after.memory > memory) reasons.add("MEMORY_BUDGET");
            if (after.latency > latency) reasons.add("P99_BUDGET");
            if (after.errors > errors) reasons.add("ERROR_BUDGET");
            if (after.errors > before.errors) reasons.add("ERROR_INCREASE");
            if (100 * after.throughput <= 95 * before.throughput) reasons.add("THROUGHPUT_REGRESSION");
            if (100 * after.latency >= 105 * before.latency) reasons.add("P99_REGRESSION");
            if (100 * after.throughput >= 105 * before.throughput) throughputWins++;
            if (100 * after.latency <= 95 * before.latency) latencyWins++;
        }
        Decision outcome;
        if (!reasons.isEmpty()) {
            outcome = Decision.ROLLBACK_RECOMMENDED;
        } else if (baselineOutsideBudget) {
            outcome = Decision.INCONCLUSIVE_BASELINE;
            reasons.add("BASELINE_OUTSIDE_BUDGET");
        } else if (3 * Math.max(throughputWins, latencyWins) < 2 * baseline.size()) {
            outcome = Decision.NO_CLEAR_GAIN;
            reasons.add("INSUFFICIENT_REPEATABLE_GAIN");
        } else {
            outcome = Decision.REVIEW_REQUIRED;
            reasons.add("REPEATED_GAIN");
        }
        return new Review(change, jdk, baseline.size(), throughputWins, latencyWins,
                Collections.unmodifiableSet(reasons), outcome);
    }
}
