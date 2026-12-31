package org.openveyra.security;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class HeadlessKeyFileProtectorTest {
    @TempDir Path dir;
    private static final char[] EXAMPLE = "fixture-strong-passphrase".toCharArray();

    @Test void randomMasterKeyWrappedAndReopenedAcrossProtectorInstances() throws Exception {
        Path file = dir.resolve("master.keyfile");
        byte[] expected;
        try (var protector = new HeadlessKeyFileProtector(file, EXAMPLE)) {
            assertTrue(protector.isAvailable());
            assertThrows(GeneralSecurityException.class, protector::unlock);
            expected = protector.unlockOrCreate(true).getEncoded();
            assertArrayEquals(expected, protector.unlockOrCreate(true).getEncoded());
            var vault = new LocalVault(protector.unlock(), new AuditLedger());
            vault.putScoped("provider", "api-key", "test-fixture-value".toCharArray());
            new FileVaultStore(dir.resolve("vault.dat")).save(
                    Map.of("provider/api-key", vault.exportScopedSealed("provider", "api-key")));
        }
        FileVaultStore.requirePrivateRegular(file);
        byte[] envelope = Files.readAllBytes(file);
        assertEquals(HeadlessKeyFileProtector.FILE_BYTES, envelope.length);
        for (int i = 0; i <= envelope.length - expected.length; i++)
            assertFalse(Arrays.equals(expected, Arrays.copyOfRange(envelope, i, i + expected.length)));
        try (var protector = new HeadlessKeyFileProtector(file, EXAMPLE)) {
            assertArrayEquals(expected, protector.unlock().getEncoded());
            var vault = new FileVaultStore(dir.resolve("vault.dat")).loadInto(protector.unlock(), new AuditLedger());
            assertEquals("test-fixture-value", vault.getScopedInternal("provider", "api-key"));
        }
        try (var other = new HeadlessKeyFileProtector(dir.resolve("other.keyfile"), EXAMPLE)) {
            assertFalse(Arrays.equals(expected, other.unlockOrCreate(true).getEncoded()));
        }
    }

    @Test void wrongPassphraseAndTamperNeverCreateReplacement() throws Exception {
        Path file = dir.resolve("master.keyfile");
        try (var correct = new HeadlessKeyFileProtector(file, EXAMPLE)) {
            correct.unlockOrCreate(true);
            byte[] original = Files.readAllBytes(file);
            try (var wrong = new HeadlessKeyFileProtector(file, "wrong-fixture-passphrase".toCharArray())) {
                assertThrows(GeneralSecurityException.class, () -> wrong.unlockOrCreate(true));
            }
            assertArrayEquals(original, Files.readAllBytes(file));
            byte[] damaged = original.clone();
            damaged[damaged.length - 1] ^= 1;
            Files.write(file, damaged);
            assertThrows(GeneralSecurityException.class, () -> correct.unlockOrCreate(true));
            assertArrayEquals(damaged, Files.readAllBytes(file));
            Files.write(file, new byte[]{1, 2, 3});
            assertThrows(GeneralSecurityException.class, () -> correct.unlockOrCreate(true));
        }
    }

    @Test void creationLeaseAndClosedProtectorFailClosed() throws Exception {
        Path file = dir.resolve("master.keyfile");
        Path marker = Files.createFile(dir.resolve("master.keyfile.creating"));
        var protector = new HeadlessKeyFileProtector(file, EXAMPLE);
        assertThrows(GeneralSecurityException.class, () -> protector.unlockOrCreate(true));
        assertFalse(Files.exists(file));
        Files.delete(marker);
        protector.unlockOrCreate(true);
        assertFalse(Files.exists(marker));
        protector.close();
        assertFalse(protector.isAvailable());
        assertThrows(GeneralSecurityException.class, protector::unlock);
    }

    @Test void posixModeAndLinkViolationsAreRefused() throws Exception {
        if (!Files.getFileStore(dir).supportsFileAttributeView("posix")) return;
        Path file = dir.resolve("master.keyfile");
        try (var protector = new HeadlessKeyFileProtector(file, EXAMPLE)) {
            protector.unlockOrCreate(true);
            assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(file));
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));
            assertThrows(GeneralSecurityException.class, protector::unlock);
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
            Path hard = Files.createLink(dir.resolve("hard"), file);
            assertThrows(GeneralSecurityException.class, protector::unlock);
            Files.delete(hard);
            Path link = Files.createSymbolicLink(dir.resolve("link"), file);
            try (var unsafe = new HeadlessKeyFileProtector(link, EXAMPLE)) {
                assertThrows(GeneralSecurityException.class, () -> unsafe.unlockOrCreate(true));
            }
        }
    }
}
