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

    private SignedPackage resign(SignedPackage original, KeyPair signerKey, String label, Instant expiry) throws Exception {
        var old = original.manifest();
        var manifest = new UpdateVerifier.Manifest(old.product(), old.versionSequence(), label,
                old.keyId(), old.payloadSha256(), expiry, "");
        var signer = Signature.getInstance("Ed25519");
        signer.initSign(signerKey.getPrivate());
        signer.update(manifest.canonicalBytes());
        var signed = new UpdateVerifier.Manifest(manifest.product(), manifest.versionSequence(),
                manifest.versionLabel(), manifest.keyId(), manifest.payloadSha256(), manifest.expiresAt(),
                Base64.getEncoder().encodeToString(signer.sign()));
        // Prove this is a valid statement for the same payload under the supplied key,
        // not a malformed or cryptographically invalid substitution.
        assertTrue(new UpdateVerifier(signerKey.getPublic(), java.util.Set.of()).verifyFile(signed,
                original.payload(), signed.versionSequence()-1, NOW.instant()).valid());
        return new SignedPackage(signed, original.payload());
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

    private void refuseDifferentTransaction(PersistentAntiRollbackStore db, SignedPackage candidate,
                                            SignedPackage previous, PublicKey publicKey, long floor,
                                            byte[] marker) throws Exception {
        Fixture untouched = new Fixture() {
            @Override public boolean committedVersionPresent() { return fail("Unexpected committed check"); }
        };
        assertThrows(SecurityException.class, () -> db.inspectNativeRecovery(candidate, previous, publicKey,
                NOW, phase -> fail("Unexpected inspection")));
        assertThrows(SecurityException.class, () -> db.installSignedPair(candidate, previous, publicKey,
                NOW, untouched, true));
        assertEquals(0, untouched.checks + untouched.installs + untouched.restores);
        assertEquals(floor, db.currentSequence());
        assertArrayEquals(marker, Files.readAllBytes(root.resolve(".state.pending")));
    }

    @Test void nativeJournalRequiresOriginalSignedStatementsAndVerificationKeyAtBothFloors() throws Exception {
        var db = PersistentAntiRollbackStore.initialize(root.resolve("state"), 1);
        var before = item(1);
        var after = item(2);
        Path pending = root.resolve(".state.pending");
        var differentlyTrusted = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var extendedBefore = resign(before,pair,before.manifest().versionLabel(),NOW.instant().plusSeconds(301));
        var extendedAfter = resign(after,pair,after.manifest().versionLabel(),NOW.instant().plusSeconds(301));
        var relabeledBefore = resign(before,pair,"2.1",before.manifest().expiresAt());
        var relabeledAfter = resign(after,pair,"2.2",after.manifest().expiresAt());
        var otherBefore = resign(before,differentlyTrusted,before.manifest().versionLabel(),before.manifest().expiresAt());
        var otherAfter = resign(after,differentlyTrusted,after.manifest().versionLabel(),after.manifest().expiresAt());
        Fixture interrupted = new Fixture();
        interrupted.interrupt = true;
        assertThrows(IOException.class, () -> db.installSignedPair(after,before,pair.getPublic(),NOW,interrupted,false));
        byte[] marker = Files.readAllBytes(pending);
        assertTrue(new String(marker,java.nio.charset.StandardCharsets.US_ASCII).matches(
                "1:[0-9a-f]{64}\n2:[0-9a-f]{64}\ntest\nNATIVE_V2:[0-9a-f]{64}\n"));

        for (long floor : java.util.List.of(1L,2L)) {
            refuseDifferentTransaction(db,extendedAfter,before,pair.getPublic(),floor,marker);
            refuseDifferentTransaction(db,after,extendedBefore,pair.getPublic(),floor,marker);
            refuseDifferentTransaction(db,relabeledAfter,before,pair.getPublic(),floor,marker);
            refuseDifferentTransaction(db,after,relabeledBefore,pair.getPublic(),floor,marker);
            refuseDifferentTransaction(db,otherAfter,otherBefore,differentlyTrusted.getPublic(),floor,marker);
            assertEquals(floor == 1 ? PersistentAntiRollbackStore.NativeRecoveryStep.REINSTALL_PREVIOUS
                    : PersistentAntiRollbackStore.NativeRecoveryStep.CONFIRM_COMMITTED,
                    db.inspectNativeRecovery(after,before,pair.getPublic(),NOW,phase ->
                        phase == PersistentAntiRollbackStore.RecoveryPhase.RESTORE_PREVIOUS
                                ? PersistentAntiRollbackStore.NativeRecoveryStep.REINSTALL_PREVIOUS
                                : PersistentAntiRollbackStore.NativeRecoveryStep.CONFIRM_COMMITTED));
            if (floor == 1) {
                assertEquals(Outcome.RESTORED,db.installSignedPair(after,before,pair.getPublic(),NOW,new Fixture(),true));
                assertEquals(Outcome.COMMITTED,db.installSignedPair(after,before,pair.getPublic(),NOW,new Fixture(),false));
                FileVaultStore.restrictOwnerOnly(Files.write(pending,marker));
            } else {
                assertEquals(Outcome.COMMITTED,db.installSignedPair(after,before,pair.getPublic(),NOW,new Fixture(),true));
            }
            assertEquals(floor == 1 ? 2 : floor,db.currentSequence());
        }
        assertFalse(db.recoveryRequired());
    }

    @Test void legacyNativeJournalIsVisibleButCannotBeInspectedRecoveredOrReinitialized() throws Exception {
        var db = PersistentAntiRollbackStore.initialize(root.resolve("state"),1);
        var before=item(1);
        var after=item(2);
        Path pending=root.resolve(".state.pending");
        byte[] marker=("1:"+before.manifest().payloadSha256()+"\n2:"+after.manifest().payloadSha256()+"\ntest\n")
                .getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        for (int floor : java.util.List.of(1,2)) {
            if (floor == 2) {
                // Use independent synthetic cleanup of the fixture to reconstruct
                // the legacy crash window after the floor changed.
                Files.delete(pending);
                db.advanceSequence(2);
            }
            FileVaultStore.restrictOwnerOnly(Files.write(pending,marker));
            assertEquals(PersistentAntiRollbackStore.RecoveryPhase.LEGACY_NATIVE,db.recoveryStatus().phase());
            refuseDifferentTransaction(db,after,before,pair.getPublic(),floor,marker);
            assertThrows(SecurityException.class, () -> db.advanceSequence(3));
            assertThrows(SecurityException.class, () -> PersistentAntiRollbackStore.initialize(root.resolve("state"),floor));
            assertThrows(SecurityException.class, () -> db.installSignedPair(after,before,pair.getPublic(),NOW,new Fixture(),false));
            assertArrayEquals(marker,Files.readAllBytes(pending));
        }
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
