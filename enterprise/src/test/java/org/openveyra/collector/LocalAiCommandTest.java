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
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class LocalAiCommandTest {
    @TempDir Path temp;

    @Test void helpExplainsSafeInteractiveReportHandoffWithoutOpeningProfiles() {
        var out = new ByteArrayOutputStream();
        var stream = new PrintStream(out);
        assertEquals(0, LocalAiCommand.run(new String[]{"--help"}, temp,
                label -> { fail("Help must not prompt"); return null; }, Map.of(), stream, stream));
        String help = out.toString();
        assertTrue(help.contains("triage <provider> <signal[,signal...]> [--allow-external] [--host <dns>] [--json]"));
        assertTrue(help.contains("offline <signal[,signal...]> [--json]"));
        assertTrue(help.contains("Protected triage --json requires an interactive terminal."));
        assertTrue(help.contains("Copy only the redacted JSON result line to Studio"));
    }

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

    @Test void operatorMustExplicitlySelectAndApproveResourceHost() throws Exception {
        var out = new ByteArrayOutputStream();
        var stream = new PrintStream(out);
        var enabled = Map.of("OPENVEYRA_BANKING_MODE", "false");
        LocalAiCommand.SecretPrompt noPrompt = label -> { fail("Unexpected prompt"); return null; };
        String host = "team.openai.azure.com";
        String[] configure = {"configure","azure-openai","deployment","--host",host};
        assertEquals(2, LocalAiCommand.run(configure, temp, noPrompt, Map.of(), stream, stream));
        assertEquals(2, LocalAiCommand.run(new String[]{"triage","azure-openai","high_gc","--host",host},
                temp, noPrompt, enabled, stream, stream));
        assertEquals(2, LocalAiCommand.run(new String[]{"configure","azure-openai","deployment"},
                temp, noPrompt, enabled, stream, stream));
        var answers = new ArrayDeque<>(List.of("profile-password", "profile-password","dummy-test-key"));
        assertEquals(0, LocalAiCommand.run(configure,temp,label -> answers.remove().toCharArray(),
                enabled,stream,stream));
        assertFalse(out.toString().contains("dummy-test-key"));
        assertEquals(host,new AiProfileStore(temp).unlock("azure-openai",host,
                "profile-password".toCharArray(),new AuditLedger()).config().endpoint().getHost());
    }
}
