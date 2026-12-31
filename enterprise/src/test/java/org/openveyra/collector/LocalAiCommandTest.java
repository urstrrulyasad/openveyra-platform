package org.openveyra.collector;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.ai.AiProfileStore;
import org.openveyra.security.AuditLedger;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

class LocalAiCommandTest {
    @TempDir Path temp;

    @Test void localConfigurationUsesHiddenInputsAndRejectsUnattendedOrUnknownCommands() throws Exception {
        var out = new ByteArrayOutputStream();
        var console = new PrintStream(out);
        assertEquals(0, LocalAiCommand.run(new String[]{"providers"}, temp, null, Map.of(), console, console));
        assertTrue(out.toString().contains("ollama"));
        assertEquals(2, LocalAiCommand.run(new String[]{"configure","ollama","model"}, temp, null, Map.of(), console, console));
        char[] one = "test-only-passphrase".toCharArray(), two = one.clone();
        var inputs = new ArrayDeque<char[]>(Arrays.asList(one, two));
        assertEquals(0, LocalAiCommand.run(new String[]{"configure","ollama","model"}, temp,
                label -> inputs.remove(), Map.of(), console, console));
        for (char c : one) assertEquals('\0', c);
        for (char c : two) assertEquals('\0', c);
        assertFalse(out.toString().contains("test-only-passphrase"));
        assertEquals("model", new AiProfileStore(temp).unlock("ollama", "test-only-passphrase".toCharArray(),
                new AuditLedger()).config().model());
        assertEquals(2, LocalAiCommand.run(new String[]{"triage","ollama","arbitrary text"}, temp,
                label -> { fail("Invalid signals must not prompt"); return null; }, Map.of(), console, console));
    }

    @Test void externalCallRequiresExplicitConsentAndBankingModeOffBeforeAnyPrompt() {
        var stream = new PrintStream(new ByteArrayOutputStream());
        LocalAiCommand.SecretPrompt noPrompt = label -> { fail("Denied command must never prompt"); return null; };
        assertEquals(2, LocalAiCommand.run(new String[]{"triage","openai","deadlock","--allow-external"}, temp, noPrompt, Map.of(), stream, stream));
        assertEquals(2, LocalAiCommand.run(new String[]{"triage","openai","deadlock"}, temp, noPrompt,
                Map.of("OPENVEYRA_BANKING_MODE","false"), stream, stream));
        assertEquals(2, LocalAiCommand.run(new String[]{"configure","openai","model"}, temp, noPrompt, Map.of(), stream, stream));
        assertEquals(2, LocalAiCommand.run(new String[]{"triage","ollama","deadlock"}, temp, noPrompt,
                Map.of("OPENVEYRA_AI_KILL_SWITCH","true"), stream, stream));
    }
}
