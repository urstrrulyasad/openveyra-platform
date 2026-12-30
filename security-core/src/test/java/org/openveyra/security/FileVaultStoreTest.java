package org.openveyra.security;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.SecretKey;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class FileVaultStoreTest {
    @Test
    void persistsAndReloadsSealedEnvelopesWithoutPlaintext(@TempDir Path dir) throws Exception {
        Path vaultPath = dir.resolve("vault.dat");
        byte[] salt = LocalVault.generateSalt();
        SecretKey key = LocalVault.deriveKey("correct-horse-battery-staple".toCharArray(), salt);
        AuditLedger audit = new AuditLedger();
        LocalVault vault = new LocalVault(key, audit);
        vault.putScoped("openai", "api-key", "sk-super-secret-value-1234".toCharArray());

        FileVaultStore store = new FileVaultStore(vaultPath);
        store.save(Map.of("openai/api-key", vault.exportScopedSealed("openai", "api-key")));

        String diskText = Files.readString(vaultPath);
        assertTrue(diskText.startsWith(FileVaultStore.FORMAT_HEADER));
        assertFalse(diskText.contains("sk-super-secret-value-1234"), "Plaintext secret must NEVER appear on disk");

        LocalVault reloaded = store.loadInto(key, audit);
        assertEquals("sk-super-secret-value-1234", reloaded.getScopedInternal("openai", "api-key"));
        assertTrue(audit.verifyIntegrity());

        SecretKey wrongKey = LocalVault.deriveKey("wrong-passphrase-value-9999".toCharArray(), salt);
        LocalVault wrongVault = store.loadInto(wrongKey, audit);
        assertThrows(GeneralSecurityException.class, () -> wrongVault.getScopedInternal("openai", "api-key"));
    }

    @Test
    void rejectsMalformedHeaderAndPlaintextEntries(@TempDir Path dir) throws Exception {
        Path vaultPath = dir.resolve("bad-vault.dat");
        FileVaultStore store = new FileVaultStore(vaultPath);
        assertThrows(IllegalArgumentException.class, () -> store.save(Map.of("openai/api-key", "sk-plaintext")));

        Files.writeString(vaultPath, "BAD-HEADER\nopenai/api-key=v1:abcd\n");
        assertThrows(SecurityException.class, store::loadRaw);
    }

    @Test
    void linuxSecretServiceProtectorFailsClosedWithoutBinding() {
        KeyProtector p = new KeyProtector.LinuxSecretServiceKeyProtector(false);
        assertFalse(p.isAvailable());
        assertThrows(GeneralSecurityException.class, p::unlock);
    }
}
