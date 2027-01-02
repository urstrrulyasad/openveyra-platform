package org.openveyra.collector;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.ai.AiProfileStore;
import org.openveyra.security.AuditLedger;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class AiCheckReportTest {
    @TempDir Path home;

    private String run(int expected, Map<String,String> env, LocalAiCommand.SecretPrompt prompt, String... args) {
        var out = new ByteArrayOutputStream();
        var err = new ByteArrayOutputStream();
        assertEquals(expected, LocalAiCommand.run(args, home.resolve("active"), prompt, env,
                new PrintStream(out), new PrintStream(err)));
        assertEquals(expected == 0, err.size() == 0);
        for (String hidden : new String[]{home.toString(), "test-profile-password", "private-model", "private-key", "team.openai.azure.com"}) {
            assertFalse(out.toString().contains(hidden));
            assertFalse(err.toString().contains(hidden));
        }
        if (expected != 0) assertEquals(0, out.size());
        return out.toString();
    }

    @Test void emitsOnlyRedactedSuccessForAnAuthenticatedSelectedSource() throws Exception {
        String provider = "azure-openai", host = "team.openai.azure.com";
        char[] passphrase = "test-profile-password".toCharArray();
        for (String root : new String[]{"active","backup"}) {
            new AiProfileStore(home.resolve(root)).configure(provider, "private-model", host,
                    passphrase, "private-key".toCharArray(), new AuditLedger());
        }
        var env = Map.of("OPENVEYRA_BANKING_MODE", "false");
        var prompt = (LocalAiCommand.SecretPrompt) label -> passphrase.clone();
        var mapper = new ObjectMapper();
        var active = mapper.readTree(run(0, env, prompt, "check", provider, "--host", host, "--json"));
        Path backup = home.resolve("backup");
        var report = mapper.readTree(run(0, env, prompt, "check", provider,
                "--backup-root", backup.toString(), "--host", host, "--json"));
        for (var json : java.util.List.of(active,report)) {
            assertEquals(5, json.size());
            assertEquals(1, json.path("schemaVersion").asInt());
            assertEquals("openveyra-ai-check", json.path("kind").asText());
            assertEquals(provider, json.path("provider").asText());
            assertEquals("LOCAL_VERIFIED", json.path("state").asText());
        }
        assertEquals("ACTIVE", active.path("source").asText());
        assertEquals("BACKUP", report.path("source").asText());
        run(2, env, label -> "incorrect-password".toCharArray(), "check", provider, "--host", host, "--json");
        run(2, Map.of(), label -> fail("Denied policy must not prompt"), "check", provider, "--host", host, "--json");
        run(2, Map.of("OPENVEYRA_AI_KILL_SWITCH","true"), label -> fail("Kill switch must not prompt"),
                "check", "ollama", "--json");
        run(2, env, label -> fail("Duplicate flag must not prompt"), "check", provider, "--json", "--host", host, "--json");
        run(2, env, label -> fail("Wrong command must not prompt"), "configure", "ollama", "private-model", "--json");
    }
}
