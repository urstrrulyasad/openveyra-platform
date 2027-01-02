package org.openveyra.collector;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.ai.AiProfileStore;
import org.openveyra.security.AuditLedger;
import org.openveyra.security.FileVaultStore;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class AiProfileBackupTest {
    @TempDir Path home;
    private static char[] password() { return "synthetic-private-passphrase".toCharArray(); }

    private String run(int expected, Map<String,String> env, LocalAiCommand.SecretPrompt prompt, String... args) {
        var out = new ByteArrayOutputStream(); var err = new ByteArrayOutputStream();
        assertEquals(expected,LocalAiCommand.run(args,home.resolve("active"),prompt,env,
                new PrintStream(out),new PrintStream(err)));
        assertEquals(expected == 0,err.size() == 0);
        for (String hidden : new String[]{home.toString(),"synthetic-private-passphrase","private-model","private-key","team.openai.azure.com"}) {
            assertFalse(out.toString().contains(hidden));
            assertFalse(err.toString().contains(hidden));
        }
        if (expected != 0) assertEquals(0,out.size());
        return out.toString();
    }

    @Test void createsVerifiedPairReopenableThroughExistingBackupCheck() throws Exception {
        Path active = home.resolve("active");
        new AiProfileStore(active).configure("ollama","private-model",password(),null,new AuditLedger());
        Path key = active.resolve("ollama/master.key"), vault = active.resolve("ollama/profile.vault");
        byte[] keyBytes = Files.readAllBytes(key), vaultBytes = Files.readAllBytes(vault);
        Path backup = home.resolve("retained backup");
        char[] supplied = password();
        var report = new ObjectMapper().readTree(run(0,Map.of(),label -> supplied,
                "backup","ollama","--to",backup.toString(),"--json"));
        assertEquals(5,report.size());
        assertEquals("openveyra-ai-check",report.path("kind").asText());
        assertEquals("BACKUP",report.path("source").asText());
        assertEquals("LOCAL_VERIFIED",report.path("state").asText());
        for (char c : supplied) assertEquals('\0',c);
        var checked = new ObjectMapper().readTree(run(0,Map.of(),label -> password(),
                "check","ollama","--backup-root",backup.toString(),"--json"));
        assertEquals(report,checked);
        assertArrayEquals(keyBytes,Files.readAllBytes(backup.resolve("ollama/master.key")));
        assertArrayEquals(vaultBytes,Files.readAllBytes(backup.resolve("ollama/profile.vault")));
        assertArrayEquals(keyBytes,Files.readAllBytes(key));
        assertArrayEquals(vaultBytes,Files.readAllBytes(vault));
        assertFalse(Files.exists(active.resolve("usage.state")));
        run(2,Map.of(),label -> fail("Must not prompt"),"backup","ollama","--to",backup.toString());
        assertArrayEquals(keyBytes,Files.readAllBytes(backup.resolve("ollama/master.key")));
    }

    @Test void refusesUnsafeDestinationMarkersAndPolicyWithoutPrompt() throws Exception {
        Path active = home.resolve("active"), target = home.resolve("new");
        new AiProfileStore(active).configure("ollama","private-model",password(),null,new AuditLedger());
        LocalAiCommand.SecretPrompt noPrompt = label -> fail("Must not prompt");
        for (Path bad : new Path[]{Path.of("relative"),active.resolve("new"),active,home,home.resolve("missing/new")})
            run(2,Map.of(),noPrompt,"backup","ollama","--to",bad.toString());
        run(2,Map.of(),noPrompt,"backup","openai","--to",target.toString());
        run(2,Map.of(),noPrompt,"backup","ollama","--to",target.toString(),"--allow-external");
        run(2,Map.of("OPENVEYRA_AI_KILL_SWITCH","true"),noPrompt,"backup","ollama","--to",target.toString());
        for (String name : new String[]{"configuring","master.key.creating"}) {
            Path marker = Files.writeString(active.resolve("ollama").resolve(name),"preserve");
            FileVaultStore.restrictOwnerOnly(marker);
            run(2,Map.of(),noPrompt,"backup","ollama","--to",target.toString());
            assertEquals("preserve",Files.readString(marker));
            Files.delete(marker);
        }
        run(2,Map.of(),null,"backup","ollama","--to",target.toString());
        assertFalse(Files.exists(target));
        try (var children = Files.list(home)) { assertEquals(1,children.count()); }
    }

    @Test void rechecksSourceAfterPromptAndRefusesRedirectedDestination() throws Exception {
        Path active = home.resolve("active"), target = home.resolve("new");
        new AiProfileStore(active).configure("ollama","private-model",password(),null,new AuditLedger());
        Path marker = active.resolve("ollama/configuring");
        // A writer appears while the interactive prompt is open.
        run(2,Map.of(),label -> {
            try {
                Files.writeString(marker,"preserve");
                FileVaultStore.restrictOwnerOnly(marker);
            } catch (java.io.IOException e) { throw new AssertionError(e); }
            return password();
        },"backup","ollama","--to",target.toString());
        assertEquals("preserve",Files.readString(marker));
        Files.delete(marker);
        assertFalse(Files.exists(target));
        Path alias = home.resolve("redirected");
        try {
            Files.createSymbolicLink(alias,home);
        } catch (UnsupportedOperationException | java.nio.file.FileSystemException e) {
            org.junit.jupiter.api.Assumptions.abort("Symlinks unavailable");
        }
        run(2,Map.of(),label -> fail("Redirected parent must not prompt"),"backup","ollama","--to",alias.resolve("new").toString());
        assertFalse(Files.exists(target));
    }

    @Test void wrongPassphraseHostOrCorruptVaultNeverPublishes() throws Exception {
        Path active = home.resolve("active"), target = home.resolve("new");
        String provider = "azure-openai", host = "team.openai.azure.com";
        new AiProfileStore(active).configure(provider,"private-model",host,password(),
                "private-key".toCharArray(),new AuditLedger());
        var env = Map.of("OPENVEYRA_BANKING_MODE","false");
        run(2,env,label -> "wrong-test-passphrase".toCharArray(),"backup",provider,"--to",target.toString(),"--host",host);
        run(2,env,label -> password(),"backup",provider,"--to",target.toString(),"--host","other.openai.azure.com");
        assertFalse(Files.exists(target));
        Path vault = active.resolve(provider).resolve("profile.vault");
        byte[] before = Files.readAllBytes(vault);
        Files.writeString(vault,"invalid cipher text");
        run(2,env,label -> password(),"backup",provider,"--to",target.toString(),"--host",host);
        assertFalse(Files.exists(target));
        try (var children = Files.list(home)) { assertEquals(1,children.count()); }
        Files.write(vault,before);
        run(0,env,label -> password(),"backup",provider,"--to",target.toString(),"--host",host);
        run(0,env,label -> password(),"check",provider,"--backup-root",target.toString(),"--host",host);
    }
}
