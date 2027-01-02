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
        public void preflight() throws IOException { checks++; }
        public boolean applyAndCheck() throws IOException {
            installs++;
            if (interrupt) throw new IOException("test interruption");
            return apply;
        }
        public boolean restoreAndCheck() throws IOException { restores++; return restore; }
        public boolean committedVersionPresent() throws IOException { return apply; }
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

    @Test void alteredPayloadAfterPreflightNeverStartsInstallerOrCreatesJournal() throws Exception {
        var db = PersistentAntiRollbackStore.initialize(root.resolve("state"), 1);
        var before = item(1);
        var after = item(2);
        for (SignedPackage altered : java.util.List.of(before, after)) {
            byte[] original = Files.readAllBytes(altered.payload());
            Fixture fixture = new Fixture() {
                @Override public void preflight() throws IOException {
                    super.preflight();
                    Files.writeString(altered.payload(), "changed after package verification");
                }
            };
            assertThrows(SecurityException.class,
                    () -> db.installSignedPair(after, before, pair.getPublic(), NOW, fixture, false));
            assertEquals(1, fixture.checks);
            assertEquals(0, fixture.installs + fixture.restores);
            assertFalse(db.recoveryRequired());
            assertEquals(1, db.currentSequence());
            Files.write(altered.payload(), original);
        }
    }

    @Test void alteredCandidateAfterInstallKeepsPriorFloorAndOriginalJournal() throws Exception {
        var db = PersistentAntiRollbackStore.initialize(root.resolve("state"), 1);
        var before = item(1);
        var after = item(2);
        Fixture fixture = new Fixture() {
            @Override public boolean applyAndCheck() throws IOException {
                boolean ok = super.applyAndCheck();
                Files.writeString(after.payload(), "changed after installer success");
                return ok;
            }
        };
        assertThrows(SecurityException.class,
                () -> db.installSignedPair(after, before, pair.getPublic(), NOW, fixture, false));
        assertEquals(1, fixture.installs);
        assertEquals(0, fixture.restores);
        assertEquals(1, db.currentSequence());
        assertTrue(db.recoveryRequired());
        byte[] journal = Files.readAllBytes(root.resolve(".state.pending"));

        // A recovery of the prior version still requires only the prior payload,
        // not a healthy candidate that may legitimately have become unavailable.
        Fixture uncertain = new Fixture() {
            @Override public boolean restoreAndCheck() throws IOException {
                boolean ok = super.restoreAndCheck();
                Files.writeString(before.payload(), "changed after restore check");
                return ok;
            }
        };
        byte[] prior = Files.readAllBytes(before.payload());
        assertThrows(SecurityException.class,
                () -> db.installSignedPair(after, before, pair.getPublic(), NOW, uncertain, true));
        assertEquals(1, db.currentSequence());
        assertArrayEquals(journal, Files.readAllBytes(root.resolve(".state.pending")));
        Files.write(before.payload(), prior);
        assertEquals(Outcome.RESTORED, db.installSignedPair(after, before, pair.getPublic(), NOW, new Fixture(), true));
        assertFalse(db.recoveryRequired());
    }

    @Test void alteredCommittedPayloadAfterProbeKeepsCommittedFloorAndJournal() throws Exception {
        var db = PersistentAntiRollbackStore.initialize(root.resolve("state"), 1);
        var before = item(1);
        var after = item(2);
        Fixture capture = new Fixture() {
            @Override public boolean applyAndCheck() throws IOException {
                super.applyAndCheck();
                throw new IOException("synthetic interrupted install");
            }
        };
        assertThrows(IOException.class, () -> db.installSignedPair(after, before, pair.getPublic(), NOW, capture, false));
        Path pending = root.resolve(".state.pending");
        byte[] journal = Files.readAllBytes(pending);
        assertEquals(Outcome.RESTORED, db.installSignedPair(after, before, pair.getPublic(), NOW, new Fixture(), true));
        assertEquals(Outcome.COMMITTED, db.installSignedPair(after, before, pair.getPublic(), NOW, new Fixture(), false));
        Files.write(pending, journal);
        FileVaultStore.restrictOwnerOnly(pending);
        byte[] candidate = Files.readAllBytes(after.payload());
        Files.delete(before.payload()); // committed confirmation does not require the prior file
        Fixture probe = new Fixture() {
            @Override public boolean committedVersionPresent() throws IOException {
                Files.writeString(after.payload(), "changed after committed probe");
                return true;
            }
        };
        assertThrows(SecurityException.class,
                () -> db.installSignedPair(after, before, pair.getPublic(), NOW, probe, true));
        assertEquals(2, db.currentSequence());
        assertArrayEquals(journal, Files.readAllBytes(pending));
        Files.write(after.payload(), candidate);
        assertEquals(Outcome.COMMITTED, db.installSignedPair(after, before, pair.getPublic(), NOW, new Fixture(), true));
        assertFalse(db.recoveryRequired());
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
