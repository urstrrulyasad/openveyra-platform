package org.openveyra.collector;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.openveyra.ai.ProviderCatalog;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Scores declared, redacted triage receipts. No provider access or claim of provenance. */
final class LocalAiEvaluation {
    private static final ObjectMapper JSON = new ObjectMapper()
            .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private static final int MAX_BYTES = 32 * 1024;
    private static final String KIND = "openveyra-ai-evaluation";
    private record Scenario(List<String> input, List<String> expected) {}
    // Predeclared priorities for this synthetic suite, not universal incident severity.
    private static final List<Scenario> SUITE = List.of(
            new Scenario(List.of("high_gc", "heap_pressure", "deadlock", "heap_pressure"),
                    List.of("deadlock", "heap_pressure", "heap_pressure", "high_gc")),
            new Scenario(List.of("thread_pressure", "latency_regression", "pool_pressure"),
                    List.of("latency_regression", "pool_pressure", "thread_pressure")),
            new Scenario(List.of("allocation_pressure", "cpu_saturation", "vulnerability_review"),
                    List.of("vulnerability_review", "cpu_saturation", "allocation_pressure")));

    private record Score(int modelOrders, int exactOrders, int providerFallbacks, int unavailable,
                         int untested, int identicalModelPairs, int doubleFallbackPairs,
                         List<List<String>> outcomes) {}

    static String review(String[] args) throws IOException {
        if (args.length == 2 && "evaluation-template".equals(args[0]) && "--json".equals(args[1])) {
            var template = JSON.createObjectNode().put("schemaVersion", 1).put("kind", KIND)
                    .put("provider", "").put("modelSha256", "").put("runtimeSha256", "").put("settingsSha256", "");
            var cases = template.putArray("cases");
            for (Scenario scenario : SUITE) {
                var item = cases.addObject();
                item.set("input", JSON.valueToTree(scenario.input()));
                item.set("expected", JSON.valueToTree(scenario.expected()));
                item.putArray("runs").add("UNTESTED").add("UNTESTED");
            }
            return JSON.writeValueAsString(template);
        }
        require(args.length == 4 && "compare-evaluations".equals(args[0]) && "--json".equals(args[3]));
        JsonNode left = read(Path.of(args[1])), right = read(Path.of(args[2]));
        require(!left.get("modelSha256").equals(right.get("modelSha256")));
        return JSON.writeValueAsString(Map.of(
                "schemaVersion", 1, "kind", "openveyra-ai-evaluation-comparison",
                "evidence", "DECLARED_ONLY", "fallbackCause", "NOT_OBSERVED",
                "sameDeclaredProvider", left.get("provider").equals(right.get("provider")),
                "sameDeclaredRuntime", left.get("runtimeSha256").equals(right.get("runtimeSha256")),
                "sameDeclaredSettings", left.get("settingsSha256").equals(right.get("settingsSha256")),
                "left", score(left), "right", score(right)));
    }

    private static JsonNode read(Path path) throws IOException {
        require(path.isAbsolute() && path.equals(path.normalize()));
        // Reject UNC roots before any remote attribute lookup.
        require(!path.getRoot().toString().startsWith("\\\\"));
        for (Path part = path; part != null; part = part.getParent()) require(!Files.isSymbolicLink(part));
        require(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS));
        byte[] bytes;
        try (var in = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            bytes = in.readNBytes(MAX_BYTES + 1);
        }
        require(bytes.length <= MAX_BYTES);
        var report = JSON.readTree(StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString());
        header(report, KIND, 7);
        require(ProviderCatalog.get(report.path("provider").textValue()).localOnly());
        for (String field : List.of("modelSha256", "runtimeSha256", "settingsSha256")) {
            var digest = report.path(field);
            require(digest.isTextual() && digest.textValue().matches("[0-9a-f]{64}"));
        }
        var cases = report.path("cases");
        require(cases.isArray() && cases.size() == SUITE.size());
        return report;
    }

    private static Score score(JsonNode report) {
        int orders = 0, exact = 0, fallback = 0, unavailable = 0, untested = 0, same = 0, bothFallback = 0;
        var outcomes = new ArrayList<List<String>>();
        for (int i = 0; i < SUITE.size(); i++) {
            Scenario scenario = SUITE.get(i);
            var item = report.get("cases").get(i);
            var runs = item.path("runs");
            require(item.isObject() && item.size() == 3 && runs.isArray() && runs.size() == 2);
            require(item.path("input").equals(JSON.valueToTree(scenario.input()))
                    && item.path("expected").equals(JSON.valueToTree(scenario.expected())));
            var pair = new ArrayList<String>();
            int ranked = 0, failed = 0;
            for (JsonNode run : runs) {
                if ("UNAVAILABLE".equals(run.textValue())) {
                    unavailable++;
                    pair.add("UNAVAILABLE");
                } else if ("UNTESTED".equals(run.textValue())) {
                    untested++;
                    pair.add("UNTESTED");
                } else {
                    header(run, "openveyra-ai-triage", 4);
                    var order = run.path("orderedSignals");
                    if ("PROVIDER_FALLBACK".equals(run.path("mode").textValue())) {
                        require(order.equals(item.get("input")));
                        fallback++;
                        failed++;
                        pair.add("FALLBACK");
                    } else {
                        require("MODEL_ORDERED".equals(run.path("mode").textValue()));
                        require(order.isArray() && order.size() == scenario.input().size());
                        var remaining = new ArrayList<>(scenario.input());
                        for (JsonNode signal : order) require(remaining.remove(signal.textValue()));
                        orders++;
                        ranked++;
                        boolean match = order.equals(item.get("expected"));
                        if (match) exact++;
                        pair.add(match ? "EXACT" : "OTHER_ORDER");
                    }
                }
            }
            if (ranked == 2 && runs.get(0).equals(runs.get(1))) same++;
            if (failed == 2) bothFallback++;
            outcomes.add(pair);
        }
        return new Score(orders, exact, fallback, unavailable, untested, same, bothFallback, outcomes);
    }

    private static void header(JsonNode node, String kind, int fields) {
        require(node.isObject() && node.size() == fields && kind.equals(node.path("kind").textValue())
                && node.path("schemaVersion").isInt() && node.get("schemaVersion").intValue() == 1);
    }

    private static void require(boolean condition) {
        if (!condition) throw new IllegalArgumentException();
    }
}
