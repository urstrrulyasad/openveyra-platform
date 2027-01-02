package org.openveyra.security;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.KeyGenerator;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.*;

class RecoveryBoundaryTest {
    @TempDir Path temp;

    @Test void privateCreateOnlySnapshotsAndWholeDirectoryRestore() throws Exception {
        Path source = Files.writeString(temp.resolve("policy.json"), "original");
        Path snapshot = temp.resolve("snapshot"), restored = temp.resolve("restored");
        assertEquals(1, RecoveryManager.createSnapshot(snapshot, List.of(source)).size());
        assertTrue(RecoveryManager.verifySnapshot(snapshot));
        assertThrows(SecurityException.class, () -> RecoveryManager.createSnapshot(snapshot, List.of(source)));
        RecoveryManager.restoreSnapshot(snapshot, restored);
        assertEquals("original", Files.readString(restored.resolve("policy.json")));
        assertThrows(SecurityException.class, () -> RecoveryManager.restoreSnapshot(snapshot, restored));
        if (Files.getFileStore(temp).supportsFileAttributeView("posix")) {
            assertEquals(PosixFilePermissions.fromString("rwx------"), Files.getPosixFilePermissions(snapshot));
            assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(snapshot.resolve("policy.json")));
            assertEquals(PosixFilePermissions.fromString("rwx------"), Files.getPosixFilePermissions(restored));
        }
    }

    @Test void unpinnedAndPinnedRestoreNeverPublishOrCreateParentInsideSource() throws Exception {
        var key = KeyGenerator.getInstance("HmacSHA256").generateKey();
        Path payload = Files.writeString(temp.resolve("settings"), "synthetic recovery content");
        Path plain = temp.resolve("plain"), authenticated = temp.resolve("authenticated");
        RecoveryManager.createSnapshot(plain, List.of(payload));
        String id = RecoveryManager.createPinnedSnapshot(authenticated, List.of(payload), key);
        for (Path snapshot : List.of(plain, authenticated)) {
            List<String> before;
            try (var files = Files.list(snapshot)) {
                before = files.map(path -> path.getFileName().toString()).sorted().toList();
            }
            Path target = snapshot.resolve("uncreated/child");
            if (snapshot.equals(plain)) {
                assertThrows(SecurityException.class, () -> RecoveryManager.restoreSnapshot(snapshot, target));
                assertThrows(SecurityException.class, () -> RecoveryManager.restoreSnapshot(snapshot, snapshot.resolve("direct")));
                assertTrue(RecoveryManager.verifySnapshot(snapshot));
            } else {
                assertThrows(SecurityException.class, () -> RecoveryManager.restoreAuthenticatedSnapshot(snapshot, target, key));
                assertThrows(SecurityException.class, () -> RecoveryManager.restoreAuthenticatedSnapshot(snapshot, snapshot.resolve("direct"), key));
                assertThrows(SecurityException.class, () -> RecoveryManager.restorePinnedSnapshot(snapshot, target, key, id));
                assertTrue(RecoveryManager.verifyPinnedSnapshot(snapshot, key, id));
            }
            try (var files = Files.list(snapshot)) {
                assertEquals(before, files.map(path -> path.getFileName().toString()).sorted().toList());
            }
            assertFalse(Files.exists(target.getParent()));
            assertEquals("synthetic recovery content", Files.readString(snapshot.resolve("settings")));
        }

        // Existing compatible behavior: create a missing separate parent for an unpinned restore.
        Path external = temp.resolve("new-parent/nested/restore");
        RecoveryManager.restoreAuthenticatedSnapshot(authenticated, external, key);
        assertEquals("synthetic recovery content", Files.readString(external.resolve("settings")));
        assertTrue(RecoveryManager.verifyPinnedSnapshot(authenticated, key, id));
    }

    @Test void rejectsDuplicateNamesReservedManifestAndEmptySnapshots() throws Exception {
        Path a = Files.writeString(temp.resolve("policy.json"), "a");
        Path b = Files.writeString(Files.createDirectory(temp.resolve("other")).resolve("POLICY.json"), "b");
        Path reserved = Files.writeString(temp.resolve("SNAPSHOT.SHA256"), "reserved");
        Path dest = temp.resolve("snap");
        assertThrows(SecurityException.class, () -> RecoveryManager.createSnapshot(dest, List.of(a, b)));
        assertThrows(SecurityException.class, () -> RecoveryManager.createSnapshot(dest, List.of(reserved)));
        assertThrows(IllegalArgumentException.class, () -> RecoveryManager.createSnapshot(dest, List.of()));
        assertFalse(Files.exists(dest));
    }

    @Test void refusesUnlistedPayloadsAndMalformedManifests() throws Exception {
        Path source = Files.writeString(temp.resolve("policy"), "safe");
        Path dest = temp.resolve("snap");
        RecoveryManager.createSnapshot(dest, List.of(source));
        Path unexpected = Files.writeString(dest.resolve("extra"), "unexpected");
        assertFalse(RecoveryManager.verifySnapshot(dest));
        Files.delete(unexpected);
        Path manifest = dest.resolve("SNAPSHOT.SHA256");
        String original = Files.readString(manifest);
        Files.writeString(manifest, original + original);
        assertFalse(RecoveryManager.verifySnapshot(dest));
        Files.writeString(manifest, "0".repeat(64) + "  ../policy\n");
        assertFalse(RecoveryManager.verifySnapshot(dest));
        Files.writeString(manifest, "0".repeat(33000));
        assertFalse(RecoveryManager.verifySnapshot(dest));
        assertThrows(SecurityException.class, () -> RecoveryManager.restoreSnapshot(dest, temp.resolve("bad")));
        assertFalse(Files.exists(temp.resolve("bad")));
    }

    @Test void authenticatedSnapshotsCannotSilentlyDowngradeOrPartiallyRestore() throws Exception {
        var macKey = KeyGenerator.getInstance("HmacSHA256").generateKey();
        Path a = Files.writeString(temp.resolve("first"), "first");
        Path b = Files.writeString(temp.resolve("second"), "second");
        Path snapshot = temp.resolve("snap");
        RecoveryManager.createAuthenticatedSnapshot(snapshot, List.of(a, b), macKey);
        assertTrue(RecoveryManager.verifyAuthenticatedSnapshot(snapshot, macKey));
        assertFalse(RecoveryManager.verifySnapshot(snapshot));
        assertThrows(SecurityException.class, () -> RecoveryManager.restoreSnapshot(snapshot, temp.resolve("unauth")));
        Files.writeString(snapshot.resolve("second"), "changed");
        assertFalse(RecoveryManager.verifyAuthenticatedSnapshot(snapshot, macKey));
        Path target = temp.resolve("restore");
        assertThrows(SecurityException.class, () -> RecoveryManager.restoreAuthenticatedSnapshot(snapshot, target, macKey));
        assertFalse(Files.exists(target));
        try (var paths = Files.list(temp)) {
            assertFalse(paths.anyMatch(p -> p.getFileName().toString().startsWith(".openveyra-recovery-")));
        }
    }

    @Test void refusesSymlinkPayloadAndDestinationParentOnPosix() throws Exception {
        if (!Files.getFileStore(temp).supportsFileAttributeView("posix")) return;
        Path source = Files.writeString(temp.resolve("policy"), "safe");
        Path snapshot = temp.resolve("snap");
        Path link = Files.createSymbolicLink(temp.resolve("link"), source);
        assertThrows(SecurityException.class, () -> RecoveryManager.createSnapshot(snapshot, List.of(link)));
        RecoveryManager.createSnapshot(snapshot, List.of(source));
        Files.delete(snapshot.resolve("policy"));
        Files.createSymbolicLink(snapshot.resolve("policy"), source);
        assertFalse(RecoveryManager.verifySnapshot(snapshot));
        Path linkedParent = Files.createSymbolicLink(temp.resolve("parent"), temp);
        assertThrows(SecurityException.class, () -> RecoveryManager.createSnapshot(linkedParent.resolve("out"), List.of(source)));
        assertFalse(Files.exists(temp.resolve("out")));
    }

    @Test void concurrentPublicationHasExactlyOneWinner() throws Exception {
        Path source = Files.writeString(temp.resolve("policy"), "safe");
        Path target = temp.resolve("snap");
        CountDownLatch start = new CountDownLatch(1);
        var pool = Executors.newFixedThreadPool(2);
        try {
            java.util.concurrent.Callable<Boolean> task = () -> {
                start.await();
                try {
                    RecoveryManager.createSnapshot(target, List.of(source));
                    return true;
                } catch (SecurityException | java.io.IOException e) { return false; }
            };
            var a = pool.submit(task);
            var b = pool.submit(task);
            start.countDown();
            assertNotEquals(a.get(), b.get());
            assertTrue(RecoveryManager.verifySnapshot(target));
        } finally {
            pool.shutdownNow();
        }
    }
}
