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
        assertThrows(GeneralSecurityException.class, () -> store.loadInto(wrongKey, audit));
    }

    @Test
    void rejectsMalformedHeaderAndPlaintextEntries(@TempDir Path dir) throws Exception {
        Path vaultPath = dir.resolve("bad-vault.dat");
        FileVaultStore store = new FileVaultStore(vaultPath);
        assertThrows(IllegalArgumentException.class, () -> store.save(Map.of("openai/api-key", "sk-plaintext")));

        Files.writeString(vaultPath, "BAD-HEADER\nopenai/api-key=v1:abcd\n");
        FileVaultStore.restrictOwnerOnly(vaultPath);
        assertThrows(SecurityException.class, store::loadRaw);
    }

    @Test
    void rejectsDuplicateOversizedAndTamperedCiphertext(@TempDir Path dir) throws Exception {
        var key = LocalVault.deriveKey("vault-test-long-passphrase".toCharArray(), LocalVault.generateSalt());
        var vault = new LocalVault(key);
        vault.putScoped("test", "api-key", "mock-test-secret".toCharArray());
        var store = new FileVaultStore(dir.resolve("vault.dat"));
        String sealed = vault.exportScopedSealed("test", "api-key");
        store.save(Map.of("test/api-key", sealed));
        String original = Files.readString(store.vaultFile());
        Files.writeString(store.vaultFile(), original + "test/api-key=" + sealed + "\n");
        assertThrows(SecurityException.class, store::loadRaw);
        Files.writeString(store.vaultFile(), "A".repeat(FileVaultStore.MAX_BYTES + 1));
        assertThrows(SecurityException.class, store::loadRaw);
        byte[] decoded = java.util.Base64.getDecoder().decode(sealed.substring(3));
        decoded[decoded.length - 1] ^= 1;
        String corrupt = "v1:" + java.util.Base64.getEncoder().encodeToString(decoded);
        Files.writeString(store.vaultFile(), FileVaultStore.FORMAT_HEADER + "\ntest/api-key=" + corrupt + "\n");
        assertThrows(GeneralSecurityException.class, () -> store.loadInto(key, null));
    }

    @Test
    void refusesPublicPermissionsAndLinksWithoutTouchingLinkTargets(@TempDir Path dir) throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(Files.getFileStore(dir).supportsFileAttributeView("posix"));
        var key = LocalVault.deriveKey("vault-test-long-passphrase".toCharArray(), LocalVault.generateSalt());
        var vault = new LocalVault(key);
        vault.putScoped("test", "api-key", "mock-test-secret".toCharArray());
        var payload = Map.of("test/api-key", vault.exportScopedSealed("test", "api-key"));
        Path target = dir.resolve("unrelated.txt");
        Files.writeString(target, "keep this unchanged");
        // The old predictable temporary name can be attacker-controlled.
        Path oldTemp = dir.resolve(".vault.dat.tmp");
        Files.createSymbolicLink(oldTemp, target);
        var store = new FileVaultStore(dir.resolve("vault.dat"));
        store.save(payload);
        assertEquals("keep this unchanged", Files.readString(target));
        assertEquals(payload, store.loadRaw());
        Files.setPosixFilePermissions(store.vaultFile(), java.nio.file.attribute.PosixFilePermissions.fromString("rw-r--r--"));
        assertThrows(SecurityException.class, store::loadRaw);
        assertThrows(SecurityException.class, () -> store.save(payload));
        FileVaultStore.restrictOwnerOnly(store.vaultFile());
        Path linked = dir.resolve("alias.dat");
        Files.createLink(linked, store.vaultFile());
        assertThrows(SecurityException.class, store::loadRaw);
        Files.delete(linked);
        assertEquals(payload, store.loadRaw());
        Files.delete(store.vaultFile());
        Files.createSymbolicLink(store.vaultFile(), target);
        assertThrows(SecurityException.class, () -> store.save(payload));
        assertThrows(SecurityException.class, store::loadRaw);
        assertEquals("keep this unchanged", Files.readString(target));
    }

    @Test
    void keyRotationDoesNotRaceWithReadsOrWrites() throws Exception {
        var key = LocalVault.deriveKey("vault-test-long-passphrase".toCharArray(), LocalVault.generateSalt());
        var vault = new LocalVault(key);
        vault.put("credential", "mock-test-secret".toCharArray());
        var executor = java.util.concurrent.Executors.newFixedThreadPool(6);
        try {
            var tasks = new java.util.ArrayList<java.util.concurrent.Future<?>>();
            for (int i = 0; i < 20; i++) {
                tasks.add(executor.submit(() -> {
                    try {
                        vault.put("credential", "mock-test-secret".toCharArray());
                        assertEquals("mock-test-secret", vault.getInternal("credential"));
                    } catch (GeneralSecurityException e) { throw new AssertionError(e); }
                }));
                tasks.add(executor.submit(() -> {
                    try {
                        byte[] bytes = new byte[32];
                        new java.security.SecureRandom().nextBytes(bytes);
                        vault.rotateMasterKey(new javax.crypto.spec.SecretKeySpec(bytes, "AES"));
                    } catch (GeneralSecurityException e) { throw new AssertionError(e); }
                }));
            }
            for (var future : tasks) future.get(10, java.util.concurrent.TimeUnit.SECONDS);
            assertEquals("mock-test-secret", vault.getInternal("credential"));
        } finally { executor.shutdownNow(); }
    }

    @Test
    void linuxSecretServiceProtectorFailsClosedWithoutBinding() {
        KeyProtector p = new KeyProtector.LinuxSecretServiceKeyProtector(false);
        assertFalse(p.isAvailable());
        assertThrows(GeneralSecurityException.class, p::unlock);
    }
    @Test void schemaAndAuthenticationUseOneSnapshot(@TempDir Path dir) throws Exception {
        var key = LocalVault.deriveKey("fixture-passphrase".toCharArray(), LocalVault.generateSalt());
        var vault = new LocalVault(key);
        vault.putScoped("example","model","before".toCharArray());
        var original = Map.of("example/model",vault.exportScopedSealed("example","model"));
        var store = new FileVaultStore(dir.resolve("profile.vault"));
        store.save(original);
        assertThrows(SecurityException.class, () -> store.loadInto(key,new AuditLedger(),fields -> false));
        vault.putScoped("example","other","after".toCharArray());
        var replacement = Map.of("example/other",vault.exportScopedSealed("example","other"));
        var loaded = store.loadInto(key,new AuditLedger(),fields -> {
            assertEquals(original.keySet(),fields);
            assertThrows(UnsupportedOperationException.class,fields::clear);
            assertDoesNotThrow(() -> store.save(replacement));
            return true;
        });
        assertEquals("before",loaded.getScopedInternal("example","model"));
        assertEquals(replacement,store.loadRaw());
    }
}
