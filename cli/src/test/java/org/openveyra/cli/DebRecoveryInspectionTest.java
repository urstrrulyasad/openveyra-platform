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
import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.TimeUnit;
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
        Path serviceFixtureRoot;
        public void requireOffline() throws IOException {
            events.add("offline");
            if (++offlineChecks == failOfflineAt) throw new IOException("Service not stopped");
            if (serviceFixtureRoot != null)
                LinuxServiceState.checkInstallation(serviceFixtureRoot, "21",
                        () -> fail("No real systemd query in package-only fixture"));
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

    private static final class NativeWaitFixture extends Process {
        boolean alive = true, timeout, interrupted, pipeFailure;
        boolean stdinClosed, waited;
        int exit;

        @Override public OutputStream getOutputStream() {
            return new ByteArrayOutputStream() {
                @Override public void close() throws IOException {
                    stdinClosed = true;
                    if (pipeFailure) throw new IOException("Synthetic pipe failure");
                }
            };
        }
        @Override public InputStream getInputStream() { return InputStream.nullInputStream(); }
        @Override public InputStream getErrorStream() { return InputStream.nullInputStream(); }
        @Override public int waitFor() { throw new AssertionError("Unbounded wait"); }
        @Override public boolean waitFor(long wait, TimeUnit unit) throws InterruptedException {
            assertEquals(600,unit.toSeconds(wait));
            waited = true;
            if (timeout) return false;
            if (interrupted) throw new InterruptedException("Synthetic interrupt");
            alive = false;
            return true;
        }
        @Override public int exitValue() {
            if (alive) throw new AssertionError("Exit not established");
            return exit;
        }
        @Override public boolean isAlive() { return alive; }
        @Override public void destroy() { throw new AssertionError("Never interrupt dpkg"); }
        @Override public Process destroyForcibly() { throw new AssertionError("Never kill dpkg"); }
    }

    @Test void verifiedNativeExitRetainsActualStatus() throws Exception {
        for (int exit : new int[]{0,1,2}) {
            var fixture = new NativeWaitFixture();
            fixture.exit = exit;
            assertEquals(exit,DebUpdateCommand.awaitNativeInstall(fixture));
            assertTrue(fixture.stdinClosed);
            assertTrue(fixture.waited);
            assertFalse(fixture.alive);
        }
    }

    @Test void uncertainNativeWaitRetainsSignedJournalAndNeverRestoresAutomatically() throws Exception {
        var prior = item(1,"1.0.0");
        var next = item(2,"1.0.1");
        byte[] original;
        for (int mode = 0; mode < 3; mode++) {
            Path dir = Files.createDirectory(home.resolve("state-" + mode));
            var store = PersistentAntiRollbackStore.initialize(dir.resolve("state"),1);
            original = Files.readAllBytes(dir.resolve("state"));
            var fixture = new NativeWaitFixture();
            fixture.timeout = mode == 0;
            fixture.interrupted = mode == 1;
            fixture.pipeFailure = mode == 2;
            var operation = new PersistentAntiRollbackStore.OfflineInstaller() {
                public void preflight() {}
                public boolean applyAndCheck() throws IOException {
                    return DebUpdateCommand.awaitNativeInstall(fixture) == 0;
                }
                public boolean restoreAndCheck() { throw new AssertionError("Never restore after uncertain wait"); }
                public boolean committedVersionPresent() { throw new AssertionError("Never confirm uncertain wait"); }
            };
            try {
                assertThrows(IOException.class, () -> store.installSignedPair(next,prior,signing.getPublic(),clock,operation,false));
                assertEquals(fixture.interrupted,Thread.currentThread().isInterrupted());
            } finally {
                Thread.interrupted();
            }
            assertTrue(fixture.alive);
            assertTrue(fixture.stdinClosed);
            assertEquals(!fixture.pipeFailure,fixture.waited);
            assertArrayEquals(original,Files.readAllBytes(dir.resolve("state")));
            assertEquals(1,store.currentSequence());
            assertTrue(store.recoveryRequired());
            assertThrows(SecurityException.class, () -> store.installSignedPair(next,prior,signing.getPublic(),clock,operation,false));
        }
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
        assertEquals(NativeRecoveryStep.CONFIRM_PREVIOUS,store.inspectNativeRecovery(next,prior,key,clock,probe));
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

    @Test void interruptedInspectionCannotAssumeOfflineWithRemainingSelectedServiceEvidence() throws Exception {
        var prior = item(1,"1.0.0"); var next = item(2,"1.0.1");
        var store = PersistentAntiRollbackStore.initialize(home.resolve("state"),1);
        var key = signing.getPublic();
        assertThrows(IOException.class, () -> store.installSignedPair(next,prior,key,clock,new Interrupted(),false));
        Path marker = home.resolve(".state.pending");
        byte[] intent = Files.readAllBytes(marker), floor = Files.readAllBytes(home.resolve("state"));

        var f = new Fixture();
        f.serviceFixtureRoot = Files.createDirectory(home.resolve("service-root"));
        Path units = Files.createDirectories(f.serviceFixtureRoot.resolve("etc/systemd/system"));
        Path sibling = Files.createDirectory(units.resolve("openveyra-17.service.d"));
        Path siblingConf = Files.writeString(sibling.resolve("override.conf"), "synthetic sibling");
        var probe = (PersistentAntiRollbackStore.NativeRecoveryProbe) phase ->
                DebUpdateCommand.inspectRecovery(phase,next,prior,f);

        Path selected = Files.createDirectory(units.resolve("openveyra-21.service.d"));
        assertThrows(IOException.class, () -> store.inspectNativeRecovery(next,prior,key,clock,probe));
        assertEquals(List.of("offline"), f.events);
        Files.delete(selected);

        Path wanted = Files.createDirectories(units.resolve("multi-user.target.wants"));
        Path enablement = wanted.resolve("openveyra-21.service");
        if (Files.getFileStore(home).supportsFileAttributeView("posix"))
            Files.createSymbolicLink(enablement,Path.of("../openveyra-21.service"));
        else Files.writeString(enablement,"synthetic leftover enablement");
        f.events.clear();
        assertThrows(IOException.class, () -> store.inspectNativeRecovery(next,prior,key,clock,probe));
        assertEquals(List.of("offline"), f.events);
        assertTrue(Files.exists(enablement,java.nio.file.LinkOption.NOFOLLOW_LINKS));
        Files.delete(enablement);

        // The selected JDK is now a package-only fixture; sibling evidence is
        // retained and must not block this read-only inspection.
        f.events.clear();
        assertEquals(NativeRecoveryStep.CONFIRM_PREVIOUS,store.inspectNativeRecovery(next,prior,key,clock,probe));
        assertEquals(List.of("offline","package-2","package-1","versions","installed-2","installed-1","offline"),f.events);
        assertEquals("synthetic sibling",Files.readString(siblingConf));
        assertArrayEquals(intent,Files.readAllBytes(marker));
        assertArrayEquals(floor,Files.readAllBytes(home.resolve("state")));
    }

    private static final class RestorationFixture implements DebUpdateCommand.Restoration, DebUpdateCommand.RestorationEvidence {
        final List<String> events = new ArrayList<>();
        PersistentAntiRollbackStore.RecoveryCandidateCheck candidateCheck;
        String status = "install ok installed|amd64|1.0.0";
        String laterStatus;
        int statusReads, offlineChecks;
        boolean exactPrior = true, exactCandidate = true, completedAttempt, uncertain, failOfflineLate;
        Path changePayloadDuringProbe;
        String priorHash="a".repeat(64), candidateHash=priorHash;
        Path priorArchive;
        DebUpdateLayout candidateLayout=new DebUpdateLayout("engine",List.of("V1__initial.sql:fixture"));
        public void requireOffline() throws IOException {
            events.add("offline");
            if (++offlineChecks == 2 && failOfflineLate) throw new IOException("Service changed");
        }
        public void checkPrior() { events.add("prior-package"); }
        public DebUpdateCommand.RestorationDecision observe() throws IOException {
            return DebUpdateCommand.observeRestoration("1.0.0","1.0.1",completedAttempt,this);
        }
        public String installedStatus() throws IOException {
            events.add("status");
            if (uncertain) throw new IOException("Unknown status");
            return ++statusReads > 1 && laterStatus != null ? laterStatus : status;
        }
        public boolean priorInstalled() { events.add("prior-layout"); return exactPrior; }
        public void authenticateCandidate() throws IOException {
            events.add("candidate-auth"); candidateCheck.verify();
        }
        public boolean candidateInstalled() throws IOException {
            events.add("candidate-layout");
            if (changePayloadDuringProbe != null) Files.writeString(changePayloadDuringProbe,"changed");
            return exactCandidate;
        }
        public void requireCandidateSchemaCompatible() throws IOException {
            events.add("candidate-schema");
            DebUpdateLayout.requireUnchangedSchema(priorHash,candidateHash,priorArchive,candidateLayout);
        }
        public boolean reinstallPrior(String expectedStatus) {
            events.add("native-prior");
            assertEquals(status,expectedStatus);
            return true;
        }
        PersistentAntiRollbackStore.OfflineInstaller operation(boolean activation) {
            return new PersistentAntiRollbackStore.OfflineInstaller() {
                public void preflight() { assertTrue(activation); }
                public boolean applyAndCheck() { assertTrue(activation); completedAttempt=true; return false; }
                public boolean restoreAndCheck() { return fail("Must receive locked candidate verifier"); }
                public boolean restoreAndCheck(PersistentAntiRollbackStore.RecoveryCandidateCheck check) throws IOException {
                    candidateCheck=check;
                    return DebUpdateCommand.restorePrevious(RestorationFixture.this);
                }
                public boolean committedVersionPresent() { return fail("Never confirm candidate at prior floor"); }
            };
        }
    }

    @Test void exactPriorRecoveryConfirmsWithoutReplayEvenWhenCandidatePayloadIsMissing() throws Exception {
        var prior = item(1,"1.0.0"); var next = item(2,"1.0.1");
        var store = PersistentAntiRollbackStore.initialize(home.resolve("state"),1);
        var sibling = PersistentAntiRollbackStore.initialize(home.resolve("sibling17"),7);
        Path data = Files.writeString(home.resolve("selected-h2.fixture"),"old snapshot");
        Path siblingData = Files.writeString(home.resolve("sibling-h2.fixture"),"sibling snapshot");
        assertThrows(IOException.class,() -> store.installSignedPair(next,prior,signing.getPublic(),clock,new Interrupted(),false));
        Files.delete(next.payload());
        var f = new RestorationFixture();
        assertEquals(PersistentAntiRollbackStore.Outcome.RESTORED,
                store.installSignedPair(next,prior,signing.getPublic(),clock,f.operation(false),true));
        assertEquals(List.of("offline","prior-package","status","prior-layout","offline","status"),f.events);
        assertEquals(1,store.currentSequence());
        assertFalse(store.recoveryRequired());
        assertEquals(7,sibling.currentSequence());
        assertFalse(sibling.recoveryRequired());
        assertEquals("old snapshot",Files.readString(data));
        assertEquals("sibling snapshot",Files.readString(siblingData));
    }

    @Test void candidateDowngradeRequiresAuthenticatedExactRetainedEvidenceAndStableState() throws Exception {
        var prior = item(1,"1.0.0"); var next = item(2,"1.0.1");
        var store = PersistentAntiRollbackStore.initialize(home.resolve("state"),1);
        assertThrows(IOException.class,() -> store.installSignedPair(next,prior,signing.getPublic(),clock,new Interrupted(),false));
        Path marker=home.resolve(".state.pending");
        byte[] journal=Files.readAllBytes(marker);
        byte[] original=Files.readAllBytes(next.payload());
        byte[] originalPrior=Files.readAllBytes(prior.payload());
        Path data=Files.writeString(home.resolve("selected-h2.fixture"),"old snapshot");
        for (String status : List.of("install ok installed|amd64|1.0.0",
                "install ok installed|amd64|9.9.9","install ok installed|arm64|1.0.1",
                "install ok unpacked|amd64|1.0.1")) {
            var f=new RestorationFixture();
            f.status=status; f.exactPrior=false;
            assertThrows(SecurityException.class,() -> store.installSignedPair(next,prior,signing.getPublic(),clock,f.operation(false),true));
            assertFalse(f.events.contains("native-prior"));
            assertFalse(f.events.contains("candidate-auth"));
            assertArrayEquals(journal,Files.readAllBytes(marker));
        }
        for (int mode=0;mode<7;mode++) {
            var f = new RestorationFixture();
            f.status="install ok installed|amd64|1.0.1";
            if (mode == 0) Files.delete(next.payload());
            if (mode == 1) Files.writeString(next.payload(),"tampered");
            if (mode == 2) f.exactCandidate=false;
            if (mode == 3) f.changePayloadDuringProbe=next.payload();
            if (mode == 4) f.failOfflineLate=true;
            if (mode == 5) f.laterStatus="install ok installed|amd64|9.9.9";
            if (mode == 6) f.changePayloadDuringProbe=prior.payload();
            Class<? extends Exception> expected = mode == 4 || mode == 5 ? IOException.class : SecurityException.class;
            assertThrows(expected,() -> store.installSignedPair(next,prior,signing.getPublic(),clock,f.operation(false),true));
            assertFalse(f.events.contains("native-prior"));
            assertArrayEquals(journal,Files.readAllBytes(marker));
            assertEquals(1,store.currentSequence());
            FileVaultStore.restrictOwnerOnly(Files.write(next.payload(),original));
            FileVaultStore.restrictOwnerOnly(Files.write(prior.payload(),originalPrior));
        }
        var unknown = new RestorationFixture();
        unknown.uncertain=true;
        assertThrows(IOException.class,() -> store.installSignedPair(next,prior,signing.getPublic(),clock,unknown.operation(false),true));
        assertFalse(unknown.events.contains("native-prior"));
        assertArrayEquals(journal,Files.readAllBytes(marker));
        assertEquals("old snapshot",Files.readString(data));

        var exact = new RestorationFixture();
        exact.status="install ok installed|amd64|1.0.1";
        assertEquals(PersistentAntiRollbackStore.Outcome.RESTORED,
                store.installSignedPair(next,prior,signing.getPublic(),clock,exact.operation(false),true));
        assertEquals(List.of("offline","prior-package","status","candidate-auth","candidate-layout",
                "candidate-schema","candidate-auth","offline","status","native-prior"),exact.events);
        assertEquals(1,store.currentSequence());
        assertFalse(store.recoveryRequired());
        assertThrows(SecurityException.class,exact.candidateCheck::verify);
    }

    @Test void changedCandidateSchemaLeavesOriginalJournalAndBothDataFixturesUntouched() throws Exception {
        var prior = item(1,"1.0.0"); var next = item(2,"1.0.1");
        var store = PersistentAntiRollbackStore.initialize(home.resolve("state"),1);
        var sibling = PersistentAntiRollbackStore.initialize(home.resolve("sibling17"),7);
        Path data=Files.writeString(home.resolve("selected-h2.fixture"),"candidate-migrated snapshot");
        Path siblingData=Files.writeString(home.resolve("sibling-h2.fixture"),"sibling snapshot");
        Path oldArchive=DebUpdateLayoutTest.collector(home.resolve("prior.jar"),"engine",List.of("V1__initial.sql"),"old application");
        Path newArchive=DebUpdateLayoutTest.collector(home.resolve("candidate.jar"),"engine",List.of("V1__initial.sql","V2__index.sql"),"new application");
        String oldDigest=DebUpdateLayoutTest.digest(oldArchive), newDigest=DebUpdateLayoutTest.digest(newArchive);
        assertThrows(IOException.class,() -> store.installSignedPair(next,prior,signing.getPublic(),clock,new Interrupted(),false));
        Path marker=home.resolve(".state.pending");
        byte[] journal=Files.readAllBytes(marker);
        for (Path archive : new Path[]{null,oldArchive}) {
            var f=new RestorationFixture();
            f.status="install ok installed|amd64|1.0.1";
            f.priorHash=oldDigest; f.candidateHash=newDigest; f.priorArchive=archive;
            f.candidateLayout=DebUpdateLayout.inspect(newArchive,newDigest);
            assertThrows(DebUpdateLayout.SchemaUnconfirmed.class,() ->
                    store.installSignedPair(next,prior,signing.getPublic(),clock,f.operation(false),true));
            assertTrue(f.events.contains("candidate-auth"));
            assertTrue(f.events.contains("candidate-schema"));
            assertFalse(f.events.contains("native-prior"));
            assertArrayEquals(journal,Files.readAllBytes(marker));
            assertEquals(1,store.currentSequence());
            assertEquals(7,sibling.currentSequence());
            assertEquals("candidate-migrated snapshot",Files.readString(data));
            assertEquals("sibling snapshot",Files.readString(siblingData));
        }
        // Cross-code recovery remains possible when the full embedded H2
        // layout is unchanged, using the original authenticated prior JAR.
        Path equivalent=DebUpdateLayoutTest.collector(home.resolve("equivalent.jar"),"engine",List.of("V1__initial.sql"),"new application");
        var f=new RestorationFixture();
        f.status="install ok installed|amd64|1.0.1";
        f.priorHash=oldDigest; f.candidateHash=DebUpdateLayoutTest.digest(equivalent); f.priorArchive=oldArchive;
        assertNotEquals(f.priorHash,f.candidateHash);
        f.candidateLayout=DebUpdateLayout.inspect(equivalent,f.candidateHash);
        assertEquals(PersistentAntiRollbackStore.Outcome.RESTORED,
                store.installSignedPair(next,prior,signing.getPublic(),clock,f.operation(false),true));
        assertTrue(f.events.contains("native-prior"));
        assertFalse(store.recoveryRequired());
        assertEquals(1,store.currentSequence());
        assertEquals(7,sibling.currentSequence());
        assertEquals("candidate-migrated snapshot",Files.readString(data));
        assertEquals("sibling snapshot",Files.readString(siblingData));
    }

    @Test void automaticRollbackOnlyRestoresItsOwnCompletedKnownCandidateAttempt() throws Exception {
        var prior = item(1,"1.0.0"); var next = item(2,"1.0.1");
        var store = PersistentAntiRollbackStore.initialize(home.resolve("state"),1);
        var failure = new RestorationFixture();
        failure.status="install ok unpacked|amd64|1.0.1";
        failure.exactCandidate=false;
        assertEquals(PersistentAntiRollbackStore.Outcome.RESTORED,
                store.installSignedPair(next,prior,signing.getPublic(),clock,failure.operation(true),false));
        assertTrue(failure.events.contains("native-prior"));
        assertFalse(failure.events.contains("candidate-layout"));
        var unknown = new RestorationFixture();
        unknown.status="install ok installed|amd64|9.9.9";
        assertThrows(SecurityException.class,() -> store.installSignedPair(next,prior,signing.getPublic(),clock,unknown.operation(true),false));
        assertFalse(unknown.events.contains("native-prior"));
        assertEquals(1,store.currentSequence());
        assertTrue(store.recoveryRequired());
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
