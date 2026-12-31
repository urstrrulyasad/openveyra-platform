package org.openveyra.security;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.SecretKey;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class DpapiKeyProtectorTest {
    @Test
    @EnabledOnOs(OS.WINDOWS)
    void realWindowsDpapiProtectsMasterKeyAcrossReloadAndRejectsTampering(@TempDir Path dir) throws Exception {
        Path blob = dir.resolve("vault-master.dpapi");
        Path vaultFile = dir.resolve("vault.dat");

        KeyProtector.WindowsDpapiKeyProtector dpapi = new KeyProtector.WindowsDpapiKeyProtector(blob);
        assertTrue(dpapi.isAvailable());

        SecretKey created = dpapi.unlockOrCreate(true);
        assertTrue(Files.isRegularFile(blob));
        assertFalse(Files.exists(dir.resolve("vault-master.dpapi.creating")));
        FileVaultStore.requirePrivateRegular(blob);
        assertEquals(32, created.getEncoded().length);

        AuditLedger audit = new AuditLedger();
        LocalVault vault = new LocalVault(created, audit);
        vault.putScoped("anthropic", "api-key", "sk-ant-dpapi-test-secret".toCharArray());
        FileVaultStore store = new FileVaultStore(vaultFile);
        store.save(Map.of("anthropic/api-key", vault.exportScopedSealed("anthropic", "api-key")));

        // Re-unlock master key strictly via Windows DPAPI and decrypt secret
        SecretKey unlocked = new KeyProtector.WindowsDpapiKeyProtector(blob).unlock();
        LocalVault reloaded = store.loadInto(unlocked, audit);
        assertEquals("sk-ant-dpapi-test-secret", reloaded.getScopedInternal("anthropic", "api-key"));

        // Corrupt DPAPI blob and verify fail-closed rejection
        String orig = Files.readString(blob);
        String tampered = (orig.startsWith("A") ? "B" : "A") + orig.substring(1);
        Files.writeString(blob, tampered);
        assertThrows(GeneralSecurityException.class, () -> new KeyProtector.WindowsDpapiKeyProtector(blob).unlock());
    }
    @Test
    @EnabledOnOs(OS.WINDOWS)
    void competingKeyCreationFailsClosed(@TempDir Path dir) throws Exception {
        Path blob = dir.resolve("vault-master.dpapi");
        Files.createFile(dir.resolve("vault-master.dpapi.creating"));
        var dpapi = new KeyProtector.WindowsDpapiKeyProtector(blob);
        assertThrows(GeneralSecurityException.class, () -> dpapi.unlockOrCreate(true));
        assertFalse(Files.exists(blob));
    }
}
