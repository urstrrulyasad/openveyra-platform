package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.security.FileVaultStore;
import org.openveyra.security.PersistentAntiRollbackStore;
import org.openveyra.security.PersistentAntiRollbackStore.SignedPackage;
import org.openveyra.security.UpdateVerifier;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.openveyra.security.PersistentAntiRollbackStore.Outcome;

/** Same staged-input boundary used by the CLI, with a synthetic protected-path
 * verifier and signed-store installer double. No native packages or OS queries. */
class RetainedPackageRecoveryTest {
    @TempDir Path root;
    private final KeyPair key = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    private final Clock clock = Clock.fixed(Instant.ofEpochSecond(1800000000L), ZoneOffset.UTC);

    RetainedPackageRecoveryTest() throws Exception {}

    private static Path protect(Path file) throws IOException {
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(file))
            throw new SecurityException("Unsafe fixture path");
        return file;
    }

    private Path stage(Path base, String name, long seq, boolean msi) throws Exception {
        Path dir = Files.createDirectory(base.resolve(name));
        byte[] bytes = ("synthetic " + seq).getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        FileVaultStore.restrictOwnerOnly(Files.write(dir.resolve(payload(msi)), bytes));
        String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        var expires = clock.instant().plusSeconds(3600);
        String label = "1.0." + seq;
        var manifest = new UpdateVerifier.Manifest("openveyra", seq, label, "fixture", hash, expires, "");
        var signature = Signature.getInstance("Ed25519");
        signature.initSign(key.getPrivate());
        signature.update(manifest.canonicalBytes());
        Files.writeString(dir.resolve("manifest.txt"), "product=openveyra\nversionSequence=" + seq
                + "\nversionLabel=" + label + "\nkeyId=fixture\npayloadSha256=" + hash
                + "\nexpiresAtEpochMs=" + expires.toEpochMilli() + "\nsignatureBase64="
                + Base64.getEncoder().encodeToString(signature.sign()) + "\n");
        return dir;
    }

    private static String payload(boolean msi) { return msi ? "package.msi" : "payload.bin"; }

    private static SignedPackage read(Path stage, boolean msi, boolean recover) throws Exception {
        if (!msi) return DebUpdateCommand.stage(stage.toString(), "fixture", recover, RetainedPackageRecoveryTest::protect);
        WindowsMsi.checkStage(stage, List.of("manifest.txt", "package.msi"), recover, RetainedPackageRecoveryTest::protect);
        return MsiUpdateCommand.read(stage, "fixture");
    }

    private static final class Installer implements PersistentAntiRollbackStore.OfflineInstaller {
        boolean interruption;
        int restored, confirmed;
        @Override public void preflight() {}
        @Override public boolean applyAndCheck() throws IOException {
            if (interruption) throw new IOException("Synthetic interruption");
            return true;
        }
        @Override public boolean restoreAndCheck() { restored++; return true; }
        @Override public boolean committedVersionPresent() { confirmed++; return true; }
    }

    private static void phase(Path state, long sequence, String phase, int expectedStatus) {
        var bytes = new ByteArrayOutputStream();
        var out = new PrintStream(bytes);
        assertEquals(expectedStatus, OpenVeyraCli.run(new String[]{"update", "state", "recovery",
                "--state", state.toString(), "--json"}, out, out));
        assertEquals("{\"installedSequence\":" + sequence + ",\"phase\":\"" + phase
                + "\",\"activationPerformed\":false}", bytes.toString().strip());
    }

    @Test void explicitRecoveryCanOmitOnlyThePayloadNotRequiredByThePendingFloor() throws Exception {
        var sibling = PersistentAntiRollbackStore.initialize(root.resolve("sibling17"), 7);
        var siblingBefore = sibling.snapshot();
        for (boolean msi : List.of(false, true)) {
            Path base = Files.createDirectory(root.resolve(msi ? "msi" : "deb"));
            Path state = base.resolve("state");
            Path marker = base.resolve(".state.pending");
            var store = PersistentAntiRollbackStore.initialize(state, 1);
            Path previous = stage(base, "previous", 1, msi), candidate = stage(base, "candidate", 2, msi);
            Path oldFile = previous.resolve(payload(msi)), newFile = candidate.resolve(payload(msi));
            byte[] oldBytes = Files.readAllBytes(oldFile), newBytes = Files.readAllBytes(newFile);
            var installer = new Installer();
            installer.interruption = true;
            assertThrows(IOException.class, () -> store.installSignedPair(read(candidate,msi,false),
                    read(previous,msi,false),key.getPublic(),clock,installer,false));
            byte[] pending = Files.readAllBytes(marker);
            phase(state,1,"RESTORE_PREVIOUS",2);

            Files.delete(newFile);
            assertThrows(SecurityException.class, () -> read(candidate,msi,false));
            assertEquals(newFile, read(candidate,msi,true).payload());
            Files.delete(oldFile);
            assertThrows(SecurityException.class, () -> store.installSignedPair(read(candidate,msi,true),
                    read(previous,msi,true),key.getPublic(),clock,installer,true));
            assertEquals(0,installer.restored);
            assertArrayEquals(pending,Files.readAllBytes(marker));
            FileVaultStore.restrictOwnerOnly(Files.write(oldFile,oldBytes));
            assertEquals(Outcome.RESTORED, store.installSignedPair(read(candidate,msi,true),
                    read(previous,msi,true),key.getPublic(),clock,installer,true));
            assertEquals(1,installer.restored);
            phase(state,1,"CLEAR",0);

            // Reconstruct the interruption after publication but before cleanup.
            FileVaultStore.restrictOwnerOnly(Files.write(newFile,newBytes));
            installer.interruption = false;
            assertEquals(Outcome.COMMITTED, store.installSignedPair(read(candidate,msi,false),
                    read(previous,msi,false),key.getPublic(),clock,installer,false));
            FileVaultStore.restrictOwnerOnly(Files.write(marker,pending));
            phase(state,2,"CHECK_COMMITTED",2);
            Files.delete(oldFile);
            assertThrows(SecurityException.class, () -> read(previous,msi,false));
            Files.delete(newFile);
            assertThrows(SecurityException.class, () -> store.installSignedPair(read(candidate,msi,true),
                    read(previous,msi,true),key.getPublic(),clock,installer,true));
            assertEquals(0,installer.confirmed);
            assertArrayEquals(pending,Files.readAllBytes(marker));
            FileVaultStore.restrictOwnerOnly(Files.write(newFile,newBytes));
            assertEquals(Outcome.COMMITTED, store.installSignedPair(read(candidate,msi,true),
                    read(previous,msi,true),key.getPublic(),clock,installer,true));
            assertEquals(1,installer.confirmed);
            phase(state,2,"CLEAR",0);
            assertEquals(siblingBefore,sibling.snapshot());
        }
    }

    @Test void absentPayloadNeverWaivesManifestOrExistingFileProtection() throws Exception {
        for (boolean msi : List.of(false,true)) {
            Path dir = stage(root, msi ? "msi" : "deb", 1, msi);
            Path file = dir.resolve(payload(msi));
            Files.delete(file);
            Files.createDirectory(file);
            assertThrows(SecurityException.class, () -> read(dir,msi,true));
            Files.delete(file);
            // A dangling link is not absence. Windows may not allow creation.
            try {
                Files.createSymbolicLink(file,dir.resolve("not-present"));
            } catch (IOException | UnsupportedOperationException | SecurityException unavailable) {
                assertTrue(Files.notExists(file, LinkOption.NOFOLLOW_LINKS));
            }
            if (Files.isSymbolicLink(file)) {
                assertThrows(SecurityException.class, () -> read(dir,msi,true));
                Files.delete(file);
            }
            Files.delete(dir.resolve("manifest.txt"));
            assertThrows(SecurityException.class, () -> read(dir,msi,true));
        }
    }
}
