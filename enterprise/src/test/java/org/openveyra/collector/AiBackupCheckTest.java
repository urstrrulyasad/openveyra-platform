package org.openveyra.collector;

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

class AiBackupCheckTest {
    @TempDir Path temp;
    private static char[] password() { return "local-test-passphrase".toCharArray(); }

    private String verify(int expected, LocalAiCommand.SecretPrompt prompt, Map<String,String> env,
                          String... args) {
        var out = new ByteArrayOutputStream();
        var err = new ByteArrayOutputStream();
        assertEquals(expected, LocalAiCommand.run(args, temp.resolve("active"), prompt, env,
                new PrintStream(out), new PrintStream(err)));
        for (String hidden : new String[]{temp.toString(), "local-test-passphrase", "private-model", "test-key"}) {
            assertFalse(out.toString().contains(hidden));
            assertFalse(err.toString().contains(hidden));
        }
        if (expected != 0) assertEquals(0, out.size());
        return out.toString();
    }

    @Test void verifiesSeparateBackupWithoutRestoringOrClearingInterruptedSetup() throws Exception {
        Path active = temp.resolve("active/ollama");
        Files.createDirectories(active);
        Path marker = Files.writeString(active.resolve("configuring"), "preserve");
        FileVaultStore.restrictOwnerOnly(marker);
        Path backup = temp.resolve("backup");
        new AiProfileStore(backup).configure("ollama", "private-model", password(), null, new AuditLedger());
        Path keyFile = backup.resolve("ollama/master.key"), vaultFile = backup.resolve("ollama/profile.vault");
        byte[] key = Files.readAllBytes(keyFile), vault = Files.readAllBytes(vaultFile);
        String[] args = {"check", "ollama", "--backup-root", backup.toString()};
        char[] supplied = password();
        assertTrue(verify(0, label -> supplied, Map.of(), args).contains("Nothing restored or activated"));
        for (char c : supplied) assertEquals('\0', c);
        verify(2, label -> "incorrect-passphrase".toCharArray(), Map.of(), args);
        assertArrayEquals(key, Files.readAllBytes(keyFile));
        assertArrayEquals(vault, Files.readAllBytes(vaultFile));
        assertEquals("preserve", Files.readString(marker));
        assertFalse(Files.exists(active.resolve("profile.vault")));
        assertFalse(Files.exists(active.resolve("master.key")));
        Path busy = Files.writeString(backup.resolve("ollama/configuring"), "preserve");
        FileVaultStore.restrictOwnerOnly(busy);
        verify(2, label -> fail("Busy backup must not prompt"), Map.of(), args);
        assertEquals("preserve", Files.readString(busy));
    }

    @Test void refusesUnsafePathsCommandsAndPolicyBeforePrompt() throws Exception {
        LocalAiCommand.SecretPrompt noPrompt = label -> fail("Must not prompt");
        Path backup = temp.resolve("backup");
        for (String root : new String[]{"relative", temp.toString(), temp.resolve("active").toString(),
                temp.resolve("active/backup").toString(), backup.toString()}) {
            verify(2, noPrompt, Map.of(), "check", "ollama", "--backup-root", root);
        }
        verify(2, noPrompt, Map.of(), "configure", "ollama", "private-model", "--backup-root", backup.toString());
        verify(2, noPrompt, Map.of(), "triage", "ollama", "deadlock", "--backup-root", backup.toString());
        verify(2, noPrompt, Map.of(), "check", "openai", "--backup-root", backup.toString());
        verify(2, noPrompt, Map.of("OPENVEYRA_AI_KILL_SWITCH", "true"), "check", "ollama", "--backup-root", backup.toString());
        assertFalse(Files.exists(backup));
        assertFalse(Files.exists(temp.resolve("active")));
    }

    @Test void refusesAliasedBackupAndKeyCreationMarker() throws Exception {
        Path backup = temp.resolve("backup");
        new AiProfileStore(backup).configure("ollama", "private-model", password(), null, new AuditLedger());
        Path busy = Files.writeString(backup.resolve("ollama/master.key.creating"), "");
        FileVaultStore.restrictOwnerOnly(busy);
        LocalAiCommand.SecretPrompt noPrompt = label -> fail("Unsafe backup must not prompt");
        verify(2, noPrompt, Map.of(), "check", "ollama", "--backup-root", backup.toString());
        Files.delete(busy);
        Path link = temp.resolve("alias");
        try {
            Files.createSymbolicLink(link, backup);
        } catch (UnsupportedOperationException | java.nio.file.FileSystemException e) {
            org.junit.jupiter.api.Assumptions.abort("Symlinks unavailable");
        }
        verify(2, noPrompt, Map.of(), "check", "ollama", "--backup-root", link.toString());
    }

    @Test void verifiesEndpointBindingAndRejectsMismatchedVault() throws Exception {
        Path backup = temp.resolve("backup");
        String provider = "azure-openai", host = "team.openai.azure.com";
        new AiProfileStore(backup).configure(provider, "private-model", host, password(),
                "test-key".toCharArray(), new AuditLedger());
        var env = Map.of("OPENVEYRA_BANKING_MODE", "false");
        verify(0, label -> password(), env, "check", provider, "--backup-root", backup.toString(), "--host", host);
        verify(2, label -> password(), env, "check", provider, "--backup-root", backup.toString(), "--host", "other.openai.azure.com");
        Path second = temp.resolve("second");
        new AiProfileStore(second).configure(provider, "private-model", host, password(),
                "test-key".toCharArray(), new AuditLedger());
        Files.copy(second.resolve(provider).resolve("master.key"), backup.resolve(provider).resolve("master.key"),
                java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        FileVaultStore.restrictOwnerOnly(backup.resolve(provider).resolve("master.key"));
        verify(2, label -> password(), env, "check", provider, "--backup-root", backup.toString(), "--host", host);
    }
}
