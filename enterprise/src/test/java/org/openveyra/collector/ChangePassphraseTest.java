package org.openveyra.collector;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.ai.AiProfileStore;
import org.openveyra.security.AuditLedger;
import org.openveyra.security.HeadlessKeyFileProtector;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayDeque;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class ChangePassphraseTest {
    @TempDir Path tmp;
    private static final String OLD = "synthetic-original", NEW = "synthetic-replacement";

    @Test void cliRewrapsExistingProfileWithoutChangingVaultOrEchoingSecrets() throws Exception {
        var audit = new AuditLedger();
        var store = new AiProfileStore(tmp);
        store.configure("ollama", "local-demo", OLD.toCharArray(), null, audit);
        var vault = tmp.resolve("ollama/profile.vault");
        byte[] sealed = Files.readAllBytes(vault);
        var bytes = new ByteArrayOutputStream();
        var out = new PrintStream(bytes);
        var cmd = new String[]{"change-passphrase","ollama"};
        assertEquals(2, LocalAiCommand.run(cmd, tmp, null, Map.of(), out, out));
        assertEquals(2, LocalAiCommand.run(cmd, tmp, label -> fail("must not ask"),
                Map.of("OPENVEYRA_AI_KILL_SWITCH","true"), out, out));
        var values = List.of(OLD.toCharArray(),NEW.toCharArray(),NEW.toCharArray());
        var prompts = new ArrayDeque<>(values);
        assertEquals(0, LocalAiCommand.run(cmd, tmp, label -> prompts.remove(), Map.of(), out, out));
        for (var value : values) for (var c : value) assertEquals('\0', c);
        assertFalse(bytes.toString().contains(OLD));
        assertFalse(bytes.toString().contains(NEW));
        assertArrayEquals(sealed, Files.readAllBytes(vault));
        assertThrows(GeneralSecurityException.class, () -> store.unlock("ollama", OLD.toCharArray(), audit));
        assertEquals("local-demo", store.unlock("ollama", NEW.toCharArray(), audit).config().model());
    }

    @Test void backupKeyRetainedAndFailuresDoNotOverwritePriorEnvelope() throws Exception {
        Path file = tmp.resolve("backup.key");
        var out = new PrintStream(new ByteArrayOutputStream());
        String[] cmd = {"change-passphrase"};
        try (var missing = new HeadlessKeyFileProtector(file, OLD.toCharArray())) {
            assertThrows(GeneralSecurityException.class, () -> missing.changePassphrase(NEW.toCharArray()));
        }
        assertFalse(Files.exists(file));
        byte[] initial;
        try (var protector = new HeadlessKeyFileProtector(file, OLD.toCharArray())) {
            initial = protector.unlockOrCreate(true).getEncoded();
            assertThrows(GeneralSecurityException.class, () -> protector.changePassphrase(OLD.toCharArray()));
        }
        byte[] envelope = Files.readAllBytes(file);
        for (var input : List.of(List.of(NEW, OLD, OLD), List.of(OLD, NEW, OLD), List.of(OLD,"short","short"))) {
            var queue = new ArrayDeque<>(input);
            assertEquals(2, LocalH2RecoveryCommand.run(cmd, file, label -> queue.remove().toCharArray(), out, out));
            assertArrayEquals(envelope, Files.readAllBytes(file));
        }
        var queue = new ArrayDeque<>(List.of(OLD, NEW, NEW));
        assertEquals(0, LocalH2RecoveryCommand.run(cmd, file, label -> queue.remove().toCharArray(), out, out));
        try (var reopened = new HeadlessKeyFileProtector(file, NEW.toCharArray())) {
            assertArrayEquals(initial, reopened.unlock().getEncoded());
        }
    }
}
