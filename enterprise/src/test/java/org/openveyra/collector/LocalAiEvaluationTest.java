package org.openveyra.collector;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.ai.AiProfileStore;
import org.openveyra.security.AuditLedger;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class LocalAiEvaluationTest {
    @TempDir Path root;
    private static final ObjectMapper JSON = new ObjectMapper();
    private final ByteArrayOutputStream out = new ByteArrayOutputStream(), err = new ByteArrayOutputStream();

    private String run(int expected, Map<String,String> env, String... args) {
        out.reset();
        err.reset();
        Path profiles = root.resolve("never-read");
        assertEquals(expected, LocalAiCommand.run(args, profiles, prompt -> fail("credential prompt"), env,
                new PrintStream(out), new PrintStream(err), () -> fail("provider factory")));
        assertFalse(Files.exists(profiles));
        String result = out.toString(StandardCharsets.UTF_8);
        if (expected != 0) assertEquals("", result);
        else assertEquals(0, err.size());
        for (String privateValue : List.of(root.toString(), "private-model", "private-reply", "ollama", "a".repeat(64))) {
            assertFalse((result + err).contains(privateValue));
        }
        return result;
    }

    private ObjectNode fixture(String digit) throws Exception {
        ObjectNode suite = (ObjectNode) JSON.readTree(run(0, Map.of(), "evaluation-template", "--json"));
        return suite.put("provider", "ollama").put("modelSha256", digit.repeat(64))
                .put("runtimeSha256", "c".repeat(64)).put("settingsSha256", "d".repeat(64));
    }

    private JsonNode receipt(String reply, int expected) throws Exception {
        out.reset();
        err.reset();
        var args = new String[]{"triage", "ollama", "high_gc,heap_pressure,deadlock,heap_pressure", "--json"};
        assertEquals(expected, LocalAiCommand.run(args, root.resolve("synthetic"), p -> "synthetic-password".toCharArray(),
                Map.of(), new PrintStream(out), new PrintStream(err),
                () -> (cfg,key,observations) -> reply.getBytes(StandardCharsets.UTF_8)));
        return JSON.readTree(out.toByteArray());
    }

    private String compare(int expected, String left, String right) throws Exception {
        Path a = Files.writeString(root.resolve("left"), left);
        Path b = Files.writeString(root.resolve("right"), right);
        String result = run(expected, Map.of(), "compare-evaluations", a.toString(), b.toString(), "--json");
        assertEquals(left, Files.readString(a));
        assertEquals(right, Files.readString(b));
        return result;
    }

    @Test void distinguishesOrderRepeatabilityFromFallbackAndMissingRuns() throws Exception {
        new AiProfileStore(root.resolve("synthetic")).configure("ollama", "private-model",
                "synthetic-password".toCharArray(), null, new AuditLedger());
        ObjectNode a = fixture("a"), b = fixture("b").put("settingsSha256", "e".repeat(64));
        var left = (ArrayNode) a.at("/cases/0/runs");
        var right = (ArrayNode) b.at("/cases/0/runs");
        for (int i = 0; i < 2; i++) {
            left.set(i, receipt("{\"orderedObservationIds\":[3,2,4,1]}", 0));
            right.set(i, receipt("private-reply", 2));
        }
        var second = (ArrayNode) a.at("/cases/1/runs");
        second.set(0, JSON.getNodeFactory().textNode("UNAVAILABLE"));
        var other = JSON.createObjectNode().put("kind", "openveyra-ai-triage")
                .put("schemaVersion", 1).put("mode", "MODEL_ORDERED");
        other.set("orderedSignals", a.at("/cases/1/input"));
        second.set(1, other);
        JsonNode result = JSON.readTree(compare(0, a.toString(), b.toString()));
        assertEquals("DECLARED_ONLY", result.get("evidence").textValue());
        assertEquals("NOT_OBSERVED", result.get("fallbackCause").textValue());
        assertTrue(result.get("sameDeclaredRuntime").booleanValue());
        assertFalse(result.get("sameDeclaredSettings").booleanValue());
        assertEquals(2, result.at("/left/exactOrders").intValue());
        assertEquals(3, result.at("/left/modelOrders").intValue());
        assertEquals(1, result.at("/left/identicalModelPairs").intValue());
        assertEquals(1, result.at("/left/unavailable").intValue());
        assertEquals(2, result.at("/left/untested").intValue());
        assertEquals("OTHER_ORDER", result.at("/left/outcomes/1/1").textValue());
        assertEquals(0, result.at("/right/modelOrders").intValue());
        assertEquals(2, result.at("/right/providerFallbacks").intValue());
        assertEquals(1, result.at("/right/doubleFallbackPairs").intValue());
    }

    private static JsonNode declaredReceipt(String mode, JsonNode order) {
        var report = JSON.createObjectNode().put("schemaVersion",1)
                .put("kind","openveyra-ai-triage").put("mode",mode);
        report.set("orderedSignals",order);
        return report;
    }

    @Test void comparesCorrespondingSlotsForSameDeclaredModelWithoutClaimingQualification() throws Exception {
        ObjectNode a = fixture("a"), b = fixture("a").put("runtimeSha256","e".repeat(64));
        var left = (ArrayNode) a.at("/cases/0/runs");
        var right = (ArrayNode) b.at("/cases/0/runs");
        // Equal OTHER_ORDER receipts still disagree with the fixed rubric.
        left.set(0,declaredReceipt("MODEL_ORDERED",a.at("/cases/0/input")));
        right.set(0,declaredReceipt("MODEL_ORDERED",b.at("/cases/0/input")));
        left.set(1,declaredReceipt("MODEL_ORDERED",a.at("/cases/0/input")));
        right.set(1,declaredReceipt("MODEL_ORDERED",JSON.valueToTree(List.of("heap_pressure","deadlock","high_gc","heap_pressure"))));
        ((ArrayNode)a.at("/cases/1/runs")).set(0,declaredReceipt("MODEL_ORDERED",a.at("/cases/1/expected")));
        ((ArrayNode)b.at("/cases/1/runs")).set(0,JSON.getNodeFactory().textNode("UNAVAILABLE"));
        ((ArrayNode)b.at("/cases/1/runs")).set(1,declaredReceipt("MODEL_ORDERED",b.at("/cases/1/expected")));
        ((ArrayNode)a.at("/cases/2/runs")).set(0,declaredReceipt("PROVIDER_FALLBACK",a.at("/cases/2/input")));
        ((ArrayNode)b.at("/cases/2/runs")).set(0,declaredReceipt("PROVIDER_FALLBACK",b.at("/cases/2/input")));
        ((ArrayNode)a.at("/cases/2/runs")).set(1,JSON.getNodeFactory().textNode("UNAVAILABLE"));
        Path leftFile = Files.writeString(root.resolve("left"),a.toString()), rightFile = Files.writeString(root.resolve("right"),b.toString());
        run(2,Map.of(),"compare-evaluations",leftFile.toString(),rightFile.toString(),"--json");
        JsonNode result = JSON.readTree(run(0,Map.of(),"compare-evaluations",leftFile.toString(),rightFile.toString(),"--same-model","--json"));
        assertEquals(11,result.size());
        assertEquals("openveyra-ai-evaluation-repeat-comparison",result.path("kind").asText());
        assertEquals("DECLARED_ONLY",result.path("evidence").asText());
        assertTrue(result.path("sameDeclaredModel").booleanValue());
        assertFalse(result.path("sameDeclaredRuntime").booleanValue());
        assertTrue(result.path("sameDeclaredSettings").booleanValue());
        assertEquals(JSON.valueToTree(List.of(List.of("IDENTICAL_MODEL_ORDER","DIFFERENT_MODEL_ORDER"),
                List.of("LEFT_MODEL_ONLY","RIGHT_MODEL_ONLY"),List.of("BOTH_FALLBACK","NO_MODEL_ORDER"))),result.get("pairedSlots"));
        assertEquals("OTHER_ORDER",result.at("/left/outcomes/0/0").asText());
        assertEquals("OTHER_ORDER",result.at("/right/outcomes/0/1").asText());
        assertEquals(a.toString(),Files.readString(leftFile));
        assertEquals(b.toString(),Files.readString(rightFile));
        assertFalse(result.has("modelSha256"));
        assertFalse(result.has("runtimeSha256"));
        assertFalse(result.has("settingsSha256"));
    }

    @Test void repeatModeRejectsOtherModelsSamePhysicalFileAndMalformedReceipts() throws Exception {
        Path a = Files.writeString(root.resolve("left"),fixture("a").toString());
        Path b = Files.writeString(root.resolve("right"),fixture("b").toString());
        run(2,Map.of(),"compare-evaluations",a.toString(),b.toString(),"--same-model","--json");
        run(2,Map.of(),"compare-evaluations",a.toString(),a.toString(),"--same-model","--json");
        try {
            Path alias = Files.createLink(root.resolve("hardlink"),a);
            run(2,Map.of(),"compare-evaluations",a.toString(),alias.toString(),"--same-model","--json");
        } catch (UnsupportedOperationException | java.nio.file.FileSystemException unavailable) {
            // Same-path refusal above still applies where hard links are unavailable.
        }
        ObjectNode same = fixture("a");
        ((ArrayNode)same.at("/cases/0/runs")).set(0,declaredReceipt("OFFLINE_RULES",same.at("/cases/0/expected")));
        Files.writeString(b,same.toString());
        run(2,Map.of(),"compare-evaluations",a.toString(),b.toString(),"--same-model","--json");
        Files.writeString(b,fixture("a").toString());
        run(2,Map.of("OPENVEYRA_AI_KILL_SWITCH","true"),"compare-evaluations",a.toString(),b.toString(),"--same-model","--json");
        run(2,Map.of(),"compare-evaluations",a.toString(),b.toString(),"--json","--same-model");
        // Two distinct files may contain identical declarations; the report
        // cannot prove independent executions, and untested slots are not matches.
        JsonNode result=JSON.readTree(run(0,Map.of(),"compare-evaluations",a.toString(),b.toString(),"--same-model","--json"));
        for(JsonNode pair:result.path("pairedSlots"))for(JsonNode slot:pair)
            assertEquals("NO_MODEL_ORDER",slot.asText());
    }

    @Test void rejectsAmbiguousFilesProvenanceAndAlteredRubrics() throws Exception {
        String a = fixture("a").toString(), b = fixture("b").toString();
        for (String invalid : List.of(a, b + "{}", b.replaceFirst("\\{", "{\"kind\":\"private-reply\","),
                b.replace("ollama", "openai"), b.replace("b".repeat(64), "B".repeat(64)),
                b.replaceFirst("deadlock", "high_gc"), b.replaceFirst("UNTESTED", "UNKNOWN"),
                b.replaceFirst("1,", "1.0,"), b + " ".repeat(32768))) {
            compare(2, a, invalid);
        }
    }

    @Test void refusesWrongMultiplicityForgedFallbackAndUnexpectedModes() throws Exception {
        ObjectNode b = fixture("b");
        var runs = (ArrayNode) b.at("/cases/0/runs");
        ObjectNode report = JSON.createObjectNode().put("schemaVersion", 1).put("kind", "openveyra-ai-triage");
        runs.set(0, report);
        String a = fixture("a").toString();
        report.set("orderedSignals", b.at("/cases/0/expected"));
        for (String mode : List.of("PROVIDER_FALLBACK", "BUDGET_DENIED", "OFFLINE_RULES")) {
            report.put("mode", mode);
            compare(2, a, b.toString());
        }
        report.put("mode", "MODEL_ORDERED");
        report.set("orderedSignals", JSON.valueToTree(List.of("high_gc","heap_pressure","deadlock","deadlock")));
        compare(2, a, b.toString());
        report.set("orderedSignals", b.at("/cases/0/input"));
        report.put("extra", "private-reply");
        compare(2, a, b.toString());
    }

    @Test void requiresLocalRegularUtf8Files() throws Exception {
        Path a = Files.writeString(root.resolve("left"), fixture("a").toString());
        Path b = Files.write(root.resolve("right"), new byte[]{(byte) 0xc3, 0x28});
        for (String wrong : List.of(b.toString(), root.toString(), "relative.json",
                root.resolve("nested/../right").toString())) {
            run(2, Map.of(), "compare-evaluations", a.toString(), wrong, "--json");
        }
        if (root.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Files.writeString(b, fixture("b").toString());
            Path link = Files.createSymbolicLink(root.resolve("alias"), b);
            run(2, Map.of(), "compare-evaluations", a.toString(), link.toString(), "--json");
        }
    }

    @Test void respectsPolicyAndRejectsUnexpectedArguments() {
        run(2, Map.of("OPENVEYRA_AI_KILL_SWITCH", "true"), "evaluation-template", "--json");
        run(2, Map.of("OPENVEYRA_AI_KILL_SWITCH", "true"), "compare-evaluations", "a", "b", "--json");
        run(2, Map.of(), "evaluation-template");
        run(2, Map.of(), "compare-evaluations", "a", "b", "--json", "--allow-external");
    }
}
