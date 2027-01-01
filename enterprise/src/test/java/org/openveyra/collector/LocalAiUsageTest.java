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
}
