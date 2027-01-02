package org.openveyra.collector;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.ai.AiProfileStore;
import org.openveyra.security.AuditLedger;
import org.openveyra.security.FileVaultStore;
import org.openveyra.security.PrivateStateFile;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class AiProfileRestoreTest {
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

    private Path backup(String provider, String host) throws Exception {
        // Build a matching separate pair, then exercise the actual restore route.
        Path backup = home.resolve("retained");
        new AiProfileStore(backup).configure(provider,"private-model",host,password(),
                "ollama".equals(provider) ? null : "private-key".toCharArray(),new AuditLedger());
        return backup;
    }

    @Test void restoresMissingDirectoryAndChecksSameEncryptedPairWithoutActivation() throws Exception {
        Path backup = backup("ollama",null), active = home.resolve("active");
        char[] supplied = password();
        var restored = new ObjectMapper().readTree(run(0,Map.of(),label -> supplied,"restore","ollama",
                "--backup-root",backup.toString(),"--confirm-offline","--json"));
        for (char c : supplied) assertEquals('\0',c);
        assertEquals(5,restored.size());
        assertEquals("ACTIVE",restored.path("source").asText());
        assertEquals("LOCAL_VERIFIED",restored.path("state").asText());
        assertEquals(restored,new ObjectMapper().readTree(run(0,Map.of(),label -> password(),"check","ollama","--json")));
        for (String file : new String[]{"master.key","profile.vault"})
            assertArrayEquals(Files.readAllBytes(backup.resolve("ollama").resolve(file)),
                    Files.readAllBytes(active.resolve("ollama").resolve(file)));
        assertFalse(Files.exists(active.resolve("usage.state")));
        assertFalse(Files.exists(active.resolve(".ollama.openveyra-publishing")));
        run(2,Map.of(),label -> fail("Present target must not prompt"),"restore","ollama",
                "--backup-root",backup.toString(),"--confirm-offline");
    }

    @Test void requiresExplicitConfirmationAndRefusesExistingEvenEmptyOrInterrupted() throws Exception {
        Path backup = backup("ollama",null), active = home.resolve("active"), target = active.resolve("ollama");
        LocalAiCommand.SecretPrompt noPrompt = label -> fail("Unsafe restore must not prompt");
        run(2,Map.of(),noPrompt,"restore","ollama","--backup-root",backup.toString());
        run(2,Map.of(),noPrompt,"restore","ollama","--backup-root",backup.toString(),"--confirm-offline","--allow-external");
        run(2,Map.of("OPENVEYRA_AI_KILL_SWITCH","true"),noPrompt,"restore","ollama","--backup-root",backup.toString(),"--confirm-offline");
        run(2,Map.of(),noPrompt,"restore","ollama","--backup-root","relative","--confirm-offline");
        run(2,Map.of(),null,"restore","ollama","--backup-root",backup.toString(),"--confirm-offline");
        Files.createDirectories(target);
        run(2,Map.of(),noPrompt,"restore","ollama","--backup-root",backup.toString(),"--confirm-offline");
        for (String leaf : new String[]{"configuring","master.key.creating","master.key"}) {
            Path marker = Files.writeString(target.resolve(leaf),"preserve");
            FileVaultStore.restrictOwnerOnly(marker);
            run(2,Map.of(),noPrompt,"restore","ollama","--backup-root",backup.toString(),"--confirm-offline");
            assertEquals("preserve",Files.readString(marker));
        }
        assertFalse(Files.exists(target.resolve("profile.vault")));
        // A prior publication marker may survive without a provider directory.
        new AiProfileStore(backup).configure("lm-studio","private-model",password(),null,new AuditLedger());
        Path publication = Files.writeString(active.resolve(".lm-studio.openveyra-publishing"),"preserve");
        var status=new ObjectMapper().readTree(run(0,Map.of(),noPrompt,"status","lm-studio","--json"));
        assertEquals("BUSY_OR_INTERRUPTED",status.path("state").asText());
        run(2,Map.of(),noPrompt,"restore","lm-studio","--backup-root",backup.toString(),"--confirm-offline");
        assertThrows(SecurityException.class,() -> new AiProfileStore(active).configure("lm-studio","private-model",password(),null,new AuditLedger()));
        assertFalse(Files.exists(active.resolve("lm-studio")));
        assertEquals("preserve",Files.readString(publication));
    }

    @Test void refusesWrongPassphraseHostAndChangedStateDuringPrompt() throws Exception {
        Path backup = backup("azure-openai","team.openai.azure.com"), active = home.resolve("active");
        var env = Map.of("OPENVEYRA_BANKING_MODE","false");
        String[] args = {"restore","azure-openai","--backup-root",backup.toString(),"--confirm-offline","--host","team.openai.azure.com"};
        run(2,Map.of(),label -> fail("Banking policy must not prompt"),args);
        run(2,env,label -> "wrong-test-passphrase".toCharArray(),args);
        run(2,env,label -> password(),"restore","azure-openai","--backup-root",backup.toString(),"--confirm-offline","--host","other.openai.azure.com");
        assertFalse(Files.exists(active));
        Path sourceMarker = backup.resolve("azure-openai/configuring");
        run(2,env,label -> {
            try { Files.writeString(sourceMarker,"preserve"); FileVaultStore.restrictOwnerOnly(sourceMarker); }
            catch (java.io.IOException e) { throw new AssertionError(e); }
            return password();
        },args);
        assertEquals("preserve",Files.readString(sourceMarker));
        Files.delete(sourceMarker);
        run(2,env,label -> {
            try { Files.createDirectories(active.resolve("azure-openai")); }
            catch (java.io.IOException e) { throw new AssertionError(e); }
            return password();
        },args);
        assertFalse(Files.exists(active.resolve("azure-openai/master.key")));
        Files.delete(active.resolve("azure-openai"));
        Path sourceVault=backup.resolve("azure-openai/profile.vault");
        byte[] intact=Files.readAllBytes(sourceVault);
        Files.writeString(sourceVault,"corrupt");
        run(2,env,label -> password(),args);
        assertFalse(Files.exists(active.resolve("azure-openai")));
        Files.write(sourceVault,intact);
        run(0,env,label -> password(),args);
        run(0,env,label -> password(),"check","azure-openai","--host","team.openai.azure.com");
    }

    @Test void refusesBackupAliasAndExistingDestinationAlias() throws Exception {
        Path backup=backup("ollama",null), active=home.resolve("active");
        Path alias=home.resolve("alias");
        try {
            Files.createSymbolicLink(alias,backup);
        } catch (UnsupportedOperationException | java.nio.file.FileSystemException e) {
            org.junit.jupiter.api.Assumptions.abort("Symlinks unavailable");
        }
        LocalAiCommand.SecretPrompt noPrompt = label -> fail("Alias must not prompt");
        run(2,Map.of(),noPrompt,"restore","ollama","--backup-root",alias.toString(),"--confirm-offline");
        Files.createSymbolicLink(active,backup);
        run(2,Map.of(),noPrompt,"restore","ollama","--backup-root",backup.toString(),"--confirm-offline");
        assertTrue(Files.isSymbolicLink(active));
        assertTrue(Files.isRegularFile(backup.resolve("ollama/master.key")));
    }

    @Test void sharedWriterLockPreventsConcurrentConfigureAndRestore() throws Exception {
        Path backup = backup("ollama",null), active = home.resolve("active");
        AiProfileStore.writerLock(active,"ollama").exclusive(session -> {
            run(2,Map.of(),label -> password(),"restore","ollama","--backup-root",backup.toString(),"--confirm-offline");
            assertThrows(PrivateStateFile.Busy.class,() -> new AiProfileStore(active).configure("ollama",
                    "private-model",password(),null,new AuditLedger()));
            assertFalse(Files.exists(active.resolve("ollama")));
            return null;
        });
        run(0,Map.of(),label -> password(),"restore","ollama","--backup-root",backup.toString(),"--confirm-offline");
    }
}
