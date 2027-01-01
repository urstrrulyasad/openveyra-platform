package org.openveyra.security;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.security.PersistentAntiRollbackStore.Outcome;
import org.openveyra.security.PersistentAntiRollbackStore.SignedPackage;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.time.*;
import java.util.Base64;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.*;

class SignedActivationTest {
    @TempDir Path root;
    private static final Clock NOW = Clock.fixed(Instant.ofEpochSecond(1800000000L), ZoneOffset.UTC);
    private final KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();

    SignedActivationTest() throws GeneralSecurityException {}

    SignedPackage item(long sequence) throws Exception {
        Path payload = Files.writeString(root.resolve("package-" + sequence), "synthetic version " + sequence);
        FileVaultStore.restrictOwnerOnly(payload);
        String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(payload)));
        Instant expiry = NOW.instant().plusSeconds(300);
        var manifest = new UpdateVerifier.Manifest("openveyra", sequence, "1." + sequence, "test", hash, expiry, "");
        var signer = Signature.getInstance("Ed25519");
        signer.initSign(pair.getPrivate());
        signer.update(manifest.canonicalBytes());
        return new SignedPackage(new UpdateVerifier.Manifest("openveyra", sequence, "1." + sequence, "test",
                hash, expiry, Base64.getEncoder().encodeToString(signer.sign())), payload);
    }

    private static class Fixture implements PersistentAntiRollbackStore.OfflineInstaller {
        int checks, installs, restores;
        boolean apply = true, restore = true, interrupt;
        public void preflight() { checks++; }
        public boolean applyAndCheck() throws IOException {
            installs++;
            if (interrupt) throw new IOException("test interruption");
            return apply;
        }
        public boolean restoreAndCheck() { restores++; return restore; }
        public boolean committedVersionPresent() { return apply; }
    }

    @Test void requiresCurrentPairAndCommitsOnlyAfterInstallerSuccess() throws Exception {
        var db = PersistentAntiRollbackStore.initialize(root.resolve("state"), 1);
        var before = item(1);
        var after = item(2);
        Fixture fixture = new Fixture();
        assertEquals(Outcome.COMMITTED, db.installSignedPair(after, before, pair.getPublic(), NOW, fixture, false));
        assertEquals(2, db.currentSequence());
        assertFalse(db.recoveryRequired());
        assertThrows(SecurityException.class, () -> db.installSignedPair(after, before, pair.getPublic(), NOW, fixture, false));
        assertEquals(1, fixture.installs);
        assertEquals(0, fixture.restores);
    }

    @Test void rejectedPairCannotStartInstaller() throws Exception {
        var db = PersistentAntiRollbackStore.initialize(root.resolve("state"), 1);
        var before = item(1);
        var after = item(2);
        Fixture fixture = new Fixture();
        assertThrows(SecurityException.class, () -> db.installSignedPair(after, before, pair.getPublic(),
                Clock.offset(NOW, Duration.ofMinutes(6)), fixture, false));
        Files.writeString(after.payload(), "changed");
        assertThrows(SecurityException.class, () -> db.installSignedPair(after, before, pair.getPublic(), NOW, fixture, false));
        db.revokeKey("test");
        var replacement = item(3);
        assertThrows(SecurityException.class, () -> db.installSignedPair(replacement, before, pair.getPublic(), NOW, fixture, false));
        assertEquals(0, fixture.checks + fixture.installs + fixture.restores);
        assertFalse(db.recoveryRequired());
        assertEquals(1, db.currentSequence());
    }

    @Test void failedCheckRollsBackAndInterruptedTransactionMustRecoverBeforeRetry() throws Exception {
        Path path = root.resolve("state");
        var db = PersistentAntiRollbackStore.initialize(path, 1);
        var before = item(1);
        var after = item(2);
        Fixture fixture = new Fixture();
        fixture.apply = false;
        assertEquals(Outcome.RESTORED, db.installSignedPair(after, before, pair.getPublic(), NOW, fixture, false));
        assertEquals(1, fixture.restores);
        assertEquals(1, db.currentSequence());
        fixture.interrupt = true;
        assertThrows(IOException.class, () -> db.installSignedPair(after, before, pair.getPublic(), NOW, fixture, false));
        var reopened = new PersistentAntiRollbackStore(path);
        assertTrue(reopened.recoveryRequired());
        assertThrows(SecurityException.class, () -> reopened.advanceSequence(3));
        assertThrows(SecurityException.class, () -> reopened.installSignedPair(after, before, pair.getPublic(), NOW, fixture, false));
        var other = item(3);
        assertThrows(SecurityException.class, () -> reopened.installSignedPair(other, before, pair.getPublic(), NOW, fixture, true));
        fixture.restore = false;
        assertThrows(IOException.class, () -> reopened.installSignedPair(after, before, pair.getPublic(), NOW, fixture, true));
        assertTrue(reopened.recoveryRequired());
        fixture.restore = true;
        assertEquals(Outcome.RESTORED, reopened.installSignedPair(after, before, pair.getPublic(), NOW, fixture, true));
        assertFalse(reopened.recoveryRequired());
        assertEquals(1, reopened.currentSequence());
        assertEquals(2, fixture.installs);
    }
}
