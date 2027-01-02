package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.security.FileVaultStore;
import org.openveyra.security.PersistentAntiRollbackStore;
import org.openveyra.security.PersistentAntiRollbackStore.NativeRecoveryStep;
import org.openveyra.security.PersistentAntiRollbackStore.RecoveryPhase;
import org.openveyra.security.PersistentAntiRollbackStore.SignedPackage;
import org.openveyra.security.UpdateVerifier.Manifest;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.time.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

/** Synthetic DEB metadata and real signed store. No dpkg, systemd, or installer process is launched. */
class DebRecoveryInspectionTest {
    @TempDir Path home;
    private final Clock clock = Clock.fixed(Instant.ofEpochSecond(1_800_000_000L),ZoneOffset.UTC);
    private final KeyPair signing = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    DebRecoveryInspectionTest() throws GeneralSecurityException {}

    private SignedPackage item(long sequence, String version) throws Exception {
        Path file = Files.writeString(home.resolve(sequence + ".deb"),"private-fixture-" + sequence);
        FileVaultStore.restrictOwnerOnly(file);
        String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file)));
        var expiry = clock.instant().plusSeconds(3600);
        var manifest = new Manifest("openveyra",sequence,version,"test",hash,expiry,"");
        var signature = Signature.getInstance("Ed25519");
        signature.initSign(signing.getPrivate());
        signature.update(manifest.canonicalBytes());
        return new SignedPackage(new Manifest("openveyra",sequence,version,"test",hash,expiry,
                Base64.getEncoder().encodeToString(signature.sign())),file);
    }

    private static final class Fixture implements DebUpdateCommand.Inspection {
        final List<String> events = new ArrayList<>();
        boolean nextInstalled, priorInstalled = true, invalidPackage, invalidOrder;
        int offlineChecks, failOfflineAt = -1;
        public void requireOffline() throws IOException {
            events.add("offline");
            if (++offlineChecks == failOfflineAt) throw new IOException("Service not stopped");
        }
        public void checkPackage(SignedPackage pkg) {
            events.add("package-" + pkg.manifest().versionSequence());
            if (invalidPackage) throw new SecurityException("Package not matched");
        }
        public void requireVersionOrder() {
            events.add("versions");
            if (invalidOrder) throw new SecurityException("Unexpected version");
        }
        public boolean installed(SignedPackage pkg) {
            long sequence = pkg.manifest().versionSequence();
            events.add("installed-" + sequence);
            return sequence == 2 ? nextInstalled : priorInstalled;
        }
    }

    private static final class Interrupted implements PersistentAntiRollbackStore.OfflineInstaller {
        public void preflight() {}
        public boolean applyAndCheck() throws IOException { throw new IOException("Synthetic interruption"); }
        public boolean restoreAndCheck() { throw new AssertionError("Not part of inspection"); }
        public boolean committedVersionPresent() { throw new AssertionError("Not part of inspection"); }
    }

    @Test void pendingInspectionUsesSignedPairWithoutChangingJournalOrFloor() throws Exception {
        var prior = item(1,"1.0.0"); var next = item(2,"1.0.1");
        var store = PersistentAntiRollbackStore.initialize(home.resolve("state"),1);
        var key = signing.getPublic();
        var f = new Fixture();
        var probe = (PersistentAntiRollbackStore.NativeRecoveryProbe) phase -> DebUpdateCommand.inspectRecovery(phase,next,prior,f);
        assertThrows(SecurityException.class, () -> store.inspectNativeRecovery(next,prior,key,clock,probe));
        assertTrue(f.events.isEmpty());
        assertThrows(IOException.class, () -> store.installSignedPair(next,prior,key,clock,new Interrupted(),false));
        Path marker = home.resolve(".state.pending");
        byte[] intent = Files.readAllBytes(marker), floor = Files.readAllBytes(home.resolve("state"));
        assertEquals(NativeRecoveryStep.REINSTALL_PREVIOUS,store.inspectNativeRecovery(next,prior,key,clock,probe));
        assertEquals(List.of("offline","package-2","package-1","versions","installed-2","installed-1","offline"),f.events);
        f.events.clear();
        f.priorInstalled = false; f.nextInstalled = true;
        assertThrows(SecurityException.class, () -> store.inspectNativeRecovery(next,prior,key,clock,probe));
        f.nextInstalled = false;
        assertThrows(SecurityException.class, () -> store.inspectNativeRecovery(next,prior,key,clock,probe));
        f.priorInstalled = true;
        f.failOfflineAt = f.offlineChecks + 2;
        assertThrows(IOException.class, () -> store.inspectNativeRecovery(next,prior,key,clock,probe));
        f.events.clear();
        byte[] good = Files.readAllBytes(next.payload());
        Files.writeString(next.payload(),"tampered");
        assertThrows(SecurityException.class, () -> store.inspectNativeRecovery(next,prior,key,clock,probe));
        assertTrue(f.events.isEmpty());
        Files.write(next.payload(),good);
        assertThrows(SecurityException.class, () -> store.inspectNativeRecovery(next,prior,key,Clock.offset(clock,Duration.ofHours(2)),probe));
        assertTrue(f.events.isEmpty());
        assertArrayEquals(intent,Files.readAllBytes(marker));
        assertArrayEquals(floor,Files.readAllBytes(home.resolve("state")));

        // Simulate the valid retained journal surviving just after floor commit.
        var simulated = new PersistentAntiRollbackStore.OfflineInstaller() {
            public void preflight() {}
            public boolean applyAndCheck() { return true; }
            public boolean restoreAndCheck() { return true; }
            public boolean committedVersionPresent() { return true; }
        };
        assertEquals(PersistentAntiRollbackStore.Outcome.RESTORED,
                store.installSignedPair(next,prior,key,clock,simulated,true));
        assertEquals(PersistentAntiRollbackStore.Outcome.COMMITTED,
                store.installSignedPair(next,prior,key,clock,simulated,false));
        Files.write(marker,intent);
        FileVaultStore.restrictOwnerOnly(marker);
        f.priorInstalled = false; f.nextInstalled = true;
        assertEquals(NativeRecoveryStep.CONFIRM_COMMITTED,store.inspectNativeRecovery(next,prior,key,clock,probe));
        f.priorInstalled = true; f.nextInstalled = false;
        assertThrows(SecurityException.class, () -> store.inspectNativeRecovery(next,prior,key,clock,probe));
        assertArrayEquals(intent,Files.readAllBytes(marker));
        assertEquals(2,store.currentSequence());
    }

    @Test void committedObservationNeverAdvisesReinstallationAndRejectsAmbiguity() throws Exception {
        var prior = item(1,"1.0.0"); var next = item(2,"1.0.1");
        var f = new Fixture();
        f.priorInstalled = false; f.nextInstalled = true;
        assertEquals(NativeRecoveryStep.CONFIRM_COMMITTED,
                DebUpdateCommand.inspectRecovery(RecoveryPhase.CHECK_COMMITTED,next,prior,f));
        f.priorInstalled = true;
        assertThrows(SecurityException.class, () -> DebUpdateCommand.inspectRecovery(RecoveryPhase.CHECK_COMMITTED,next,prior,f));
        f.nextInstalled = false;
        assertThrows(SecurityException.class, () -> DebUpdateCommand.inspectRecovery(RecoveryPhase.CHECK_COMMITTED,next,prior,f));
        f.invalidPackage = true;
        assertThrows(SecurityException.class, () -> DebUpdateCommand.inspectRecovery(RecoveryPhase.RESTORE_PREVIOUS,next,prior,f));
        f.invalidPackage = false; f.invalidOrder = true;
        assertThrows(SecurityException.class, () -> DebUpdateCommand.inspectRecovery(RecoveryPhase.RESTORE_PREVIOUS,next,prior,f));
        assertThrows(SecurityException.class, () -> DebUpdateCommand.inspectRecovery(RecoveryPhase.BUNDLE_PENDING,next,prior,f));
    }

    @Test void invalidCliArgumentsAreRejectedBeforeAnyNativeProbe() {
        var output = new ByteArrayOutputStream();
        var stream = new PrintStream(output);
        for (String args : List.of("inspect-deb", "inspect-deb 13 /next /prior /key id /state",
                "inspect-deb 21 /next /prior /key ../../private /state",
                "inspect-deb 21 /next /prior /key id /state --confirm-offline",
                "inspect-deb 21 /next /prior /key id /state --json extra"))
            assertEquals(2, OpenVeyraCli.run(("update " + args).split(" "),stream,stream));
        assertFalse(output.toString().contains("private"));
    }
}
