package org.openveyra.collector;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.ai.AiProfileStore;
import org.openveyra.security.AuditLedger;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

class OfflineAiCommandTest {
    @TempDir Path temp;
    private static final String PASSPHRASE = "synthetic-profile-password";
    private static final Map<String,String> EXTERNAL = Map.of("OPENVEYRA_BANKING_MODE","false");
    private static final LocalAiCommand.SecretPrompt DENY_PROMPT = label -> fail("Unexpected prompt");
    private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    private final PrintStream out = new PrintStream(bytes);

    private String run(int expected, Map<String,String> policy, LocalAiCommand.SecretPrompt prompt,
                       String... args) {
        bytes.reset();
        int code = LocalAiCommand.run(args, temp, prompt, policy, out, out);
        assertEquals(expected, code);
        String text = bytes.toString();
        for (String hidden : List.of(PASSPHRASE, "synthetic-model", "synthetic-key", "tenant.openai.azure.com",
                temp.toString(), "private-value")) assertFalse(text.contains(hidden));
        return text;
    }

    @Test void fixedPlaybookIsIndependentOfInputOrderAndNeverCreatesLocalState() throws Exception {
        String first = run(0,Map.of(),null,"offline","high_gc,deadlock,heap_pressure");
        assertEquals(first,run(0,EXTERNAL,DENY_PROMPT,"offline","heap_pressure,high_gc,deadlock"));
        assertTrue(first.indexOf("deadlock:") >= 0 && first.indexOf("deadlock:") < first.indexOf("heap_pressure:"));
        assertTrue(first.contains("high_gc:"));
        assertFalse(first.contains("allocation_pressure:"));
        assertTrue(first.contains("No provider contacted"));
        String all = "heap_pressure,deadlock,thread_pressure,cpu_saturation,high_gc,allocation_pressure,"
                + "latency_regression,pool_pressure,vulnerability_review";
        String text = run(0,Map.of(),DENY_PROMPT,"offline",all);
        for (var signal : all.split(",")) assertTrue(text.contains(signal+": "));
        try (var contents=Files.list(temp)) { assertEquals(0,contents.count()); }
    }

    @Test void offlineJsonContainsOnlyFixedPriorityCodesAndNeverTouchesProfiles() throws Exception {
        var mapper = new com.fasterxml.jackson.databind.ObjectMapper();
        var text = run(0,Map.of(),DENY_PROMPT,"offline","high_gc,heap_pressure,deadlock","--json");
        var expected = mapper.readTree("""
                {"schemaVersion":1,"kind":"openveyra-ai-triage","mode":"OFFLINE_RULES",
                 "orderedSignals":["deadlock","heap_pressure","high_gc"]}
                """);
        assertEquals(expected,mapper.readTree(text));
        assertEquals(expected,mapper.readTree(run(0,EXTERNAL,DENY_PROMPT,"offline","deadlock,high_gc,heap_pressure","--json")));
        for (String invalid : List.of("deadlock,deadlock","deadlock,private-value","", "x".repeat(257)))
            assertFalse(run(2,Map.of(),DENY_PROMPT,"offline",invalid,"--json").contains("openveyra-ai-triage"));
        assertFalse(run(2,Map.of("OPENVEYRA_AI_KILL_SWITCH","true"),DENY_PROMPT,"offline","deadlock","--json").contains("openveyra-ai-triage"));
        assertFalse(run(2,Map.of(),DENY_PROMPT,"offline","deadlock","--json","--json").contains("openveyra-ai-triage"));
        try (var contents = Files.list(temp)) { assertEquals(0,contents.count()); }
    }

    @Test void malformedInputAndPolicyRefusalsNeverPrompt() {
        for (String input : List.of("", "deadlock,", "high_gc,high_gc", "high_gc,private-value",
                "private-value", "x".repeat(257), "heap_pressure, deadlock"))
            run(2,Map.of(),DENY_PROMPT,"offline",input);
        for (String stop : List.of("true","unknown","")) {
            var env = Map.of("OPENVEYRA_AI_KILL_SWITCH",stop);
            run(2,env,DENY_PROMPT,"offline","deadlock");
            run(2,env,DENY_PROMPT,"check","ollama");
        }
        run(2,EXTERNAL,DENY_PROMPT,"offline","high_gc","--allow-external");
        run(2,EXTERNAL,DENY_PROMPT,"check","openai","--allow-external");
        run(2,EXTERNAL,DENY_PROMPT,"check","azure-openai");
        run(2,EXTERNAL,DENY_PROMPT,"check","ollama","--host","host.example.com");
        run(2,Map.of(),DENY_PROMPT,"check","openai");
        run(2,Map.of(),DENY_PROMPT,"check","azure-openai","--host","tenant.openai.azure.com");
        run(2,Map.of(),null,"check","ollama");
    }

    @Test void verifiesButDoesNotCreateRepairOrReplaceLocalProfile() throws Exception {
        var prompt = (LocalAiCommand.SecretPrompt)label -> PASSPHRASE.toCharArray();
        run(2,Map.of(),prompt,"check","ollama");
        Path dir = temp.resolve("ollama");
        assertFalse(Files.exists(dir));
        new AiProfileStore(temp).configure("ollama","synthetic-model",PASSPHRASE.toCharArray(),null,new AuditLedger());
        Path key = dir.resolve("master.key"), file = dir.resolve("profile.vault");
        byte[] original = Files.readAllBytes(file), originalKey = Files.readAllBytes(key);
        char[] entered = PASSPHRASE.toCharArray();
        assertTrue(run(0,Map.of(),label->entered,"check","ollama").contains("verified locally"));
        assertArrayEquals(new char[entered.length],entered);
        char[] wrong = "invalid-secret-password".toCharArray();
        run(2,Map.of(),label->wrong,"check","ollama");
        assertArrayEquals(new char[wrong.length],wrong);
        Files.createFile(dir.resolve("configuring"));
        run(2,Map.of(),prompt,"check","ollama");
        Files.delete(dir.resolve("configuring"));
        assertArrayEquals(original,Files.readAllBytes(file));
        assertArrayEquals(originalKey,Files.readAllBytes(key));
        Files.writeString(file,"invalid");
        run(2,Map.of(),prompt,"check","ollama");
        assertEquals("invalid",Files.readString(file));
        assertFalse(Files.exists(temp.resolve("usage.state")));
    }

    @Test void explicitResourceBindingRequiredWithoutTransportOrLedger() throws Exception {
        var prompt = (LocalAiCommand.SecretPrompt)label -> PASSPHRASE.toCharArray();
        var store = new AiProfileStore(temp);
        store.configure("azure-openai","synthetic-model","tenant.openai.azure.com",
                PASSPHRASE.toCharArray(),"synthetic-key".toCharArray(),new AuditLedger());
        String ok = run(0,EXTERNAL,prompt,"check","azure-openai","--host","tenant.openai.azure.com");
        assertTrue(ok.contains("No provider contacted"));
        run(2,EXTERNAL,prompt,"check","azure-openai","--host","different.openai.azure.com");
        assertFalse(Files.exists(temp.resolve("usage.state")));
    }
}
