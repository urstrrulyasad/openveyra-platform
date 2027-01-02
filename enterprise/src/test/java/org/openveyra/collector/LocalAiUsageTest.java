package org.openveyra.collector;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.ai.AiGateway;
import org.openveyra.security.PrivateStateFile;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.*;
import java.util.List;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

class LocalAiUsageTest {
    @TempDir Path tmp;
    private final Clock fixed = Clock.fixed(Instant.parse("2027-01-01T23:59:59Z"), ZoneOffset.UTC);
    private final AiGateway.TriageResult fallback =
            new AiGateway.TriageResult("ignored", List.of(1), true, "must-not-persist");

    @Test void shareBudgetAcrossProvidersButNeverBlockLocalCallsAtTheExternalCap() throws Exception {
        var first = new LocalAiUsage(tmp, fixed);
        var second = new LocalAiUsage(tmp, fixed);
        first.setLimit(1);
        first.invoke("openai", 512, () -> {
            assertThrows(PrivateStateFile.Busy.class, () -> second.invoke("gemini", 10, () -> fail()));
            return fallback;
        });
        assertThrows(LocalAiUsage.Exhausted.class, () -> second.invoke("anthropic", 64, () -> fail()));
        assertEquals(fallback, second.invoke("ollama", 64, () -> fallback));
        assertEquals(1, first.status().externalCalls());
        assertEquals(1, first.status().localCalls());
        assertFalse(Files.readString(tmp.resolve("usage.state")).contains("must-not-persist"));
        var next = new LocalAiUsage(tmp, Clock.offset(fixed, Duration.ofSeconds(2)));
        assertEquals(0, next.status().externalCalls());
        assertEquals(1, next.status().limit());
        next.invoke("gemini", 512, () -> fallback);
        assertThrows(java.io.IOException.class, first::status);
    }

    @Test void preserveReservationOnFailureAndRejectCorruptionBeforeCalling() throws Exception {
        var budget = new LocalAiUsage(tmp, fixed);
        budget.setLimit(1);
        assertThrows(IllegalStateException.class, () -> budget.invoke("openai", 512,
                () -> { throw new IllegalStateException("aborted"); }));
        assertEquals(LocalAiUsage.Outcome.RESERVED, budget.status().recent().get(1).outcome());
        assertThrows(LocalAiUsage.Exhausted.class, () -> budget.invoke("gemini", 64, () -> fail()));
        Files.writeString(tmp.resolve("usage.state"), "truncated");
        assertThrows(java.io.IOException.class, () -> budget.invoke("gemini", 64, () -> fail()));
    }

    @Test void cliDisplaysQuotaAndZeroDoesNotEnableCloudOrRequestCredentials() {
        var capture = new ByteArrayOutputStream();
        var out = new PrintStream(capture);
        for (var args : List.of(new String[]{"limit","0"}, new String[]{"usage"}))
            assertEquals(0, LocalAiCommand.run(args, tmp, null, Map.of(), out, out));
        assertTrue(capture.toString().contains("external attempts: 0/0"));
        assertEquals(2, LocalAiCommand.run(new String[]{"limit","-1"}, tmp, null, Map.of(), out, out));
        assertEquals(2, LocalAiCommand.run(new String[]{"limit","1000001"}, tmp, null, Map.of(), out, out));
    }

    @Test void reportSeparatesTheUtcDayFromRecentOutcomesAndPreservesLargeCounters() throws Exception {
        var budget = new LocalAiUsage(tmp, fixed);
        budget.setLimit(2);
        budget.invoke("openai", 512, () -> fallback);
        budget.invoke("ollama", 100, () -> new AiGateway.TriageResult("not-exported", List.of(1), false, "private"));
        assertThrows(IllegalStateException.class, () -> budget.invoke("gemini", 20,
                () -> { throw new IllegalStateException("interrupted"); }));
        budget.setLimit(1);
        assertThrows(LocalAiUsage.Exhausted.class, () -> budget.invoke("anthropic", 256, () -> fail()));
        var mapper = new com.fasterxml.jackson.databind.ObjectMapper();
        var report = mapper.readTree(LocalAiCommand.usageJson(budget.status()));
        assertEquals(mapper.readTree("""
                {"schemaVersion":1,"kind":"openveyra-ai-usage","utcDate":"2027-01-01",
                 "externalLimit":1,"externalAttempts":2,"localAttempts":"1","recentCompleted":1,
                 "recentFallback":1,"recentReserved":1,"recentDenied":1,"recentLimitChanges":2}
                """), report);
        var tomorrow = new LocalAiUsage(tmp, Clock.offset(fixed, Duration.ofSeconds(2)));
        var reset = mapper.readTree(LocalAiCommand.usageJson(tomorrow.status()));
        assertEquals("2027-01-02", reset.required("utcDate").asText());
        assertEquals(0, reset.required("externalAttempts").asInt());
        assertEquals("0", reset.required("localAttempts").asText());
        assertEquals(1, reset.required("recentReserved").asInt());
        var max = new LocalAiUsage.Usage(LocalDate.of(2027,1,1),0,0,Long.MAX_VALUE,List.of());
        assertEquals("9223372036854775807", mapper.readTree(LocalAiCommand.usageJson(max)).required("localAttempts").textValue());
    }

    @Test void cliUsageJsonNeverPromptsSpendsOrEmitsPartialStateOnFailure() throws Exception {
        var capture = new ByteArrayOutputStream();
        var out = new PrintStream(capture);
        var errors = new ByteArrayOutputStream();
        var err = new PrintStream(errors);
        var usage = new LocalAiUsage(tmp, Clock.systemUTC());
        usage.setLimit(0);
        Path file = tmp.resolve("usage.state");
        byte[] before = Files.readAllBytes(file);
        var args = new String[]{"usage","--json"};
        assertEquals(0, LocalAiCommand.run(args, tmp, label -> fail("no prompt"),
                Map.of("OPENVEYRA_AI_KILL_SWITCH","true"),out,err));
        assertArrayEquals(before, Files.readAllBytes(file));
        assertEquals(1, capture.toString().lines().count());
        assertTrue(capture.toString().contains("\"externalLimit\":0"));
        assertEquals(0, errors.size());
        capture.reset();
        assertEquals(2, LocalAiCommand.run(new String[]{"usage","--json","extra"},tmp,null,Map.of(),out,err));
        Files.writeString(file,"private-test-value");
        assertEquals(2, LocalAiCommand.run(args,tmp,null,Map.of(),out,err));
        assertEquals(0, capture.size());
        assertFalse(errors.toString().contains("private-test-value"));
    }
}
