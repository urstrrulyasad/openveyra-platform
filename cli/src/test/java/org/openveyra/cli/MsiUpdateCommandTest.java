package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.security.FileVaultStore;
import org.openveyra.security.PersistentAntiRollbackStore;
import org.openveyra.security.PersistentAntiRollbackStore.Outcome;
import org.openveyra.security.PersistentAntiRollbackStore.SignedPackage;
import org.openveyra.security.UpdateVerifier.Manifest;
import org.openveyra.cli.MsiUpdateCommand.Presence;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.time.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

/** Real Ed25519 and protected state, deterministic in-process Windows Installer substitute. Never launches MSI. */
class MsiUpdateCommandTest {
    @TempDir Path root;
    private final Clock clock = Clock.fixed(Instant.ofEpochSecond(1_800_000_000L), ZoneOffset.UTC);
    private final KeyPair key = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    MsiUpdateCommandTest() throws GeneralSecurityException {}

    private SignedPackage item(int seq, String version) throws Exception {
        Path path = Files.writeString(root.resolve(seq + ".msi"), "test only " + seq);
        FileVaultStore.restrictOwnerOnly(path);
        var hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path)));
        var expires = clock.instant().plusSeconds(3600);
        var m = new Manifest("openveyra", seq, version, "test", hash, expires, "");
        var signer = Signature.getInstance("Ed25519");
        signer.initSign(key.getPrivate());
        signer.update(m.canonicalBytes());
        return new SignedPackage(new Manifest("openveyra", seq, version, "test", hash, expires,
                Base64.getEncoder().encodeToString(signer.sign())), path);
    }

    private static final class Fixture implements MsiUpdateCommand.Installer {
        final List<Long> attempts = new ArrayList<>();
        int exit;
        int observations, bundleOnObservation, mutateOnObservation;
        Path mutatePayload;
        Process nativeWait;
        long installed = 1;
        boolean sameCode, transactionChecked, bundled, running, runningAfterInstall;
        boolean absentAfterFatal, absentAfterSuccess;
        Path mutateAfterInstall;
        @Override public void requireNoKnownTargetProcess() throws IOException {
            if (running) throw new IOException("Selected JDK still running");
        }
        @Override public boolean relatedBundle() { return bundled; }
        @Override public String productCode(SignedPackage item, boolean requireRollback) {
            if (requireRollback) transactionChecked = true;
            return sameCode ? "same" : item.manifest().versionLabel();
        }
        @Override public Presence presence(SignedPackage item, String code) throws IOException {
            if (++observations == bundleOnObservation) bundled = true;
            if (observations == mutateOnObservation && mutatePayload != null)
                Files.writeString(mutatePayload, "test-only retained package changed during observation");
            return installed == 0 ? Presence.ABSENT : installed == item.manifest().versionSequence()
                    ? Presence.EXACT : Presence.OTHER;
        }
        @Override public int install(SignedPackage item) throws IOException {
            long seq = item.manifest().versionSequence();
            attempts.add(seq);
            int status = nativeWait == null ? exit : WindowsMsi.awaitNativeInstall(nativeWait);
            if (status == 0) installed = absentAfterSuccess ? 0 : seq;
            if (status == 1603 && absentAfterFatal) {
                installed = 0;
                exit = 0; // a separate prior replay may succeed
                absentAfterFatal = false;
            }
            if (mutateAfterInstall != null) Files.writeString(mutateAfterInstall,"changed during signed native action");
            if (runningAfterInstall) running = true;
            return status;
        }
    }

    private static final class NativeWaitFixture extends Process {
        boolean alive = true, timeout, interrupted, pipeFailure;
        boolean stdinClosed, waited;
        int exit;

        @Override public java.io.OutputStream getOutputStream() {
            return new ByteArrayOutputStream() {
                @Override public void close() throws IOException {
                    stdinClosed = true;
                    if (pipeFailure) throw new IOException("Synthetic stdin close failure");
                }
            };
        }
        @Override public java.io.InputStream getInputStream() { return java.io.InputStream.nullInputStream(); }
        @Override public java.io.InputStream getErrorStream() { return java.io.InputStream.nullInputStream(); }
        @Override public int waitFor() { throw new AssertionError("Unbounded native wait"); }
        @Override public boolean waitFor(long wait, java.util.concurrent.TimeUnit unit) throws InterruptedException {
            assertEquals(900, unit.toSeconds(wait));
            waited = true;
            if (timeout) return false;
            if (interrupted) throw new InterruptedException("Synthetic interruption");
            alive = false;
            return true;
        }
        @Override public int exitValue() {
            if (alive) throw new AssertionError("Exit not established");
            return exit;
        }
        @Override public boolean isAlive() { return alive; }
        @Override public void destroy() { throw new AssertionError("Never terminate live MSI"); }
        @Override public Process destroyForcibly() { throw new AssertionError("Never force terminate live MSI"); }
    }

    @Test void absentMachineProductCannotByItselfEstablishPriorSchemaCompatibility() throws Exception {
        var prior = item(1,"1.0.0");
        var candidate = item(2,"1.0.1");
        var state = PersistentAntiRollbackStore.initialize(root.resolve("state"),1);
        var fixture = new Fixture();
        var wait = new NativeWaitFixture();
        fixture.nativeWait = wait;
        wait.timeout = true;
        assertThrows(IOException.class,() -> state.installSignedPair(candidate,prior,key.getPublic(),clock,
                new MsiUpdateCommand(fixture,candidate,prior),false));
        byte[] pending = Files.readAllBytes(root.resolve(".state.pending"));

        // After interruption an operator may have started the new Studio and
        // later removed its machine MSI. Per-user data remains outside the
        // Program Files target. These are inert schema marker files, not H2 DBs.
        Path data = Files.createDirectories(root.resolve("profile/LocalAppData/OpenVeyraStudio/jdk-21/data"));
        Path schema = Files.writeString(data.resolve("schema-version.fixture"),"V2 candidate schema");
        Path sibling = Files.createDirectories(root.resolve("profile/LocalAppData/OpenVeyraStudio/jdk-17/data"));
        Path siblingSchema = Files.writeString(sibling.resolve("schema-version.fixture"),"V1 sibling schema");
        fixture.nativeWait = null;
        fixture.installed = 0;
        fixture.attempts.clear();
        Files.delete(candidate.payload()); // prior-only contract is insufficient for downgrade evidence

        assertThrows(SecurityException.class,() -> state.installSignedPair(candidate,prior,key.getPublic(),clock,
                new MsiUpdateCommand(fixture,candidate,prior),true));
        assertTrue(fixture.attempts.isEmpty());
        assertArrayEquals(pending,Files.readAllBytes(root.resolve(".state.pending")));
        assertEquals(1,state.currentSequence());
        assertEquals("V2 candidate schema",Files.readString(schema));
        assertEquals("V1 sibling schema",Files.readString(siblingSchema));

        // Independently restored exact prior product can be confirmed without
        // native replay, still using the prior-only payload contract.
        fixture.installed = 1;
        assertEquals(Outcome.RESTORED,state.installSignedPair(candidate,prior,key.getPublic(),clock,
                new MsiUpdateCommand(fixture,candidate,prior),true));
        assertTrue(fixture.attempts.isEmpty());
        assertFalse(state.recoveryRequired());
        assertEquals(1,state.currentSequence());
        assertEquals("V2 candidate schema",Files.readString(schema));
        assertEquals("V1 sibling schema",Files.readString(siblingSchema));
    }

    @Test void nativeMsiWaitKeepsExactExitStatusWhenCompletionIsConfirmed() throws Exception {
        for (int status : List.of(0, 1603, 3010, 1641)) {
            var process = new NativeWaitFixture();
            process.exit = status;
            assertEquals(status, WindowsMsi.awaitNativeInstall(process));
            assertTrue(process.stdinClosed);
            assertTrue(process.waited);
            assertFalse(process.alive);
        }
    }

    @Test void uncertainMsiWaitPreservesSelectedAndIndependentSiblingRecoveryState() throws Exception {
        var prior = item(1,"1.0.0");
        var next = item(2,"1.0.1");

        // Separate per-major state directories and retained input fixtures; the
        // actual Windows maintenance path is never accessed by this test.
        var siblingPrior = item(8,"1.0.0");
        var siblingNext = item(9,"1.0.1");
        Path siblingDir = Files.createDirectory(root.resolve("jdk-8"));
        var sibling = PersistentAntiRollbackStore.initialize(siblingDir.resolve("state"), 8);
        var siblingInstaller = new Fixture();
        siblingInstaller.installed = 8;
        var siblingWait = new NativeWaitFixture();
        siblingWait.timeout = true;
        siblingInstaller.nativeWait = siblingWait;
        assertThrows(IOException.class, () -> sibling.installSignedPair(siblingNext, siblingPrior, key.getPublic(), clock,
                new MsiUpdateCommand(siblingInstaller, siblingNext, siblingPrior), false));
        byte[] siblingFloor = Files.readAllBytes(siblingDir.resolve("state"));
        byte[] siblingJournal = Files.readAllBytes(siblingDir.resolve(".state.pending"));

        for (int mode = 0; mode < 3; mode++) {
            Path selected = Files.createDirectory(root.resolve("jdk-21-attempt-" + mode));
            var store = PersistentAntiRollbackStore.initialize(selected.resolve("state"), 1);
            byte[] floor = Files.readAllBytes(selected.resolve("state"));
            var installer = new Fixture();
            var process = new NativeWaitFixture();
            process.timeout = mode == 0;
            process.interrupted = mode == 1;
            process.pipeFailure = mode == 2;
            installer.nativeWait = process;
            try {
                assertThrows(IOException.class, () -> store.installSignedPair(next, prior, key.getPublic(), clock,
                        new MsiUpdateCommand(installer, next, prior), false));
                assertEquals(process.interrupted, Thread.currentThread().isInterrupted());
            } finally {
                Thread.interrupted();
            }
            assertTrue(process.alive);
            assertTrue(process.stdinClosed);
            assertEquals(!process.pipeFailure, process.waited);
            assertEquals(List.of(2L), installer.attempts, "No automatic prior install while outcome is unknown");
            assertEquals(1, store.currentSequence());
            assertArrayEquals(floor, Files.readAllBytes(selected.resolve("state")));
            assertTrue(store.recoveryRequired());
            Path pending = selected.resolve(".state.pending");
            byte[] journal = Files.readAllBytes(pending);
            assertThrows(SecurityException.class, () -> store.installSignedPair(next, prior, key.getPublic(), clock,
                    new MsiUpdateCommand(installer, next, prior), false));
            assertEquals(List.of(2L), installer.attempts);
            assertArrayEquals(journal, Files.readAllBytes(pending));
            assertEquals(8, sibling.currentSequence());
            assertTrue(sibling.recoveryRequired());
            assertArrayEquals(siblingFloor, Files.readAllBytes(siblingDir.resolve("state")));
            assertArrayEquals(siblingJournal, Files.readAllBytes(siblingDir.resolve(".state.pending")));
        }
        assertEquals(List.of(9L), siblingInstaller.attempts);
    }

    @Test void signedMsiBytesAreRecheckedAfterPackageMetadataAndInstalledObservation() throws Exception {
        var prior = item(1, "1.0.0");
        var next = item(2, "1.0.1");
        var db = PersistentAntiRollbackStore.initialize(root.resolve("state"), 1);
        byte[] original = Files.readAllBytes(next.payload());
        var preflight = new Fixture();
        preflight.mutateOnObservation = 1;
        preflight.mutatePayload = next.payload();
        assertThrows(SecurityException.class,
                () -> db.installSignedPair(next, prior, key.getPublic(), clock,
                        new MsiUpdateCommand(preflight, next, prior), false));
        assertTrue(preflight.attempts.isEmpty());
        assertFalse(db.recoveryRequired());
        assertEquals(1, db.currentSequence());

        Files.write(next.payload(), original);
        var installed = new Fixture();
        installed.mutateOnObservation = 2;
        installed.mutatePayload = next.payload();
        assertThrows(SecurityException.class,
                () -> db.installSignedPair(next, prior, key.getPublic(), clock,
                        new MsiUpdateCommand(installed, next, prior), false));
        assertEquals(List.of(2L), installed.attempts);
        assertEquals(2, installed.installed); // native operation already completed
        assertTrue(db.recoveryRequired());
        assertEquals(1, db.currentSequence()); // not falsely committed
    }

    @Test void numericMsiOrderAndExplicitOperatorArguments() {
        assertTrue(MsiUpdateCommand.version("1.10.0") > MsiUpdateCommand.version("1.9.65535"));
        assertEquals(0xffff_ffffL, MsiUpdateCommand.version("255.255.65535"));
        for (var v : List.of("1.2.3.4","1.2.3-preview","01.2.3","1.256.3","256.0.0","1.2.65536","1.2"))
            assertThrows(IllegalArgumentException.class, () -> MsiUpdateCommand.version(v));
        var log = new ByteArrayOutputStream();
        var out = new PrintStream(log);
        for (var args : List.of("activate-msi 17 arbitrary", "activate-msi 13 key --confirm-offline",
                "recover-msi 21 ../untrusted --confirm-offline", "activate-msi 8 key --confirm-offline extra"))
            assertEquals(2, OpenVeyraCli.run(("update " + args).split(" "), out, out));
        if (!LocalWindowsStudio.windows())
            assertEquals(2, OpenVeyraCli.run("update activate-msi 21 key --confirm-offline".split(" "), out, out));
        assertFalse(log.toString().contains("untrusted"));
    }

    @Test void upgradesOnlyTheCurrentProductAndNeverLowersTheFloor() throws Exception {
        var prior = item(1, "0.1.9");
        var next = item(2, "0.1.10");
        var db = PersistentAntiRollbackStore.initialize(root.resolve("state"), 1);
        var f = new Fixture();
        var command = new MsiUpdateCommand(f, next, prior);
        assertThrows(SecurityException.class, () -> new MsiUpdateCommand(f, prior, next));
        f.sameCode = true;
        assertThrows(SecurityException.class, () -> db.installSignedPair(next,prior,key.getPublic(),clock,command,false));
        f.sameCode = false;
        f.installed = 3;
        assertThrows(SecurityException.class, () -> db.installSignedPair(next,prior,key.getPublic(),clock,command,false));
        assertTrue(f.attempts.isEmpty());
        f.installed = 1;
        assertEquals(Outcome.COMMITTED,db.installSignedPair(next,prior,key.getPublic(),clock,command,false));
        assertTrue(f.transactionChecked);
        assertEquals(List.of(2L), f.attempts);
        assertEquals(2,db.currentSequence());
        assertFalse(db.recoveryRequired());
        assertThrows(SecurityException.class, () -> db.installSignedPair(next,prior,key.getPublic(),clock,command,true));
    }

    @Test void nativeRollbackMustBeConfirmedAndAmbiguityRetainsJournal() throws Exception {
        var prior = item(1, "1.0.0");
        var next = item(2, "2.0.0");
        var db = PersistentAntiRollbackStore.initialize(root.resolve("state"), 1);
        var f = new Fixture();
        var command = new MsiUpdateCommand(f,next,prior);
        f.exit = 1603;
        assertEquals(Outcome.RESTORED,db.installSignedPair(next,prior,key.getPublic(),clock,command,false));
        assertFalse(db.recoveryRequired());
        assertEquals(List.of(2L), f.attempts);
        f.exit = 3010;
        assertThrows(IOException.class, () -> db.installSignedPair(next,prior,key.getPublic(),clock,command,false));
        assertTrue(db.recoveryRequired());
        f.installed = 2;
        f.exit = 0;
        assertThrows(IOException.class, () -> db.installSignedPair(next,prior,key.getPublic(),clock,command,true));
        assertTrue(db.recoveryRequired());
        assertEquals(List.of(2L,2L), f.attempts);
        f.installed = 0;
        byte[] marker = Files.readAllBytes(root.resolve(".state.pending"));
        assertThrows(SecurityException.class,() -> db.installSignedPair(next,prior,key.getPublic(),clock,command,true));
        assertArrayEquals(marker,Files.readAllBytes(root.resolve(".state.pending")));
        assertEquals(List.of(2L,2L),f.attempts);
        f.installed = 1;
        assertEquals(Outcome.RESTORED,db.installSignedPair(next,prior,key.getPublic(),clock,command,true));
        assertEquals(List.of(2L,2L),f.attempts);
        assertEquals(1,db.currentSequence());
        assertFalse(db.recoveryRequired());
    }

    @Test void absentFamilyReplayRequiresCompletedFatalAttemptInSameActivation() throws Exception {
        var prior = item(1,"1.0.0");
        var next = item(2,"1.0.1");
        var db = PersistentAntiRollbackStore.initialize(root.resolve("state"),1);
        var f = new Fixture();
        f.exit=1603;
        f.absentAfterFatal=true;
        assertEquals(Outcome.RESTORED,db.installSignedPair(next,prior,key.getPublic(),clock,new MsiUpdateCommand(f,next,prior),false));
        assertEquals(List.of(2L,1L),f.attempts);
        assertEquals(1,db.currentSequence());
        assertFalse(db.recoveryRequired());

        // A claimed successful candidate replacement followed by absence is
        // not a completed fatal native rollback condition.
        f.attempts.clear();
        f.absentAfterSuccess=true;
        assertThrows(SecurityException.class,() -> db.installSignedPair(next,prior,key.getPublic(),clock,
                new MsiUpdateCommand(f,next,prior),false));
        assertEquals(List.of(2L),f.attempts);
        assertTrue(db.recoveryRequired());
        assertEquals(1,db.currentSequence());
    }

    @Test void interruptedRecoveryCannotReuseFatalAttemptEvidenceFromEarlierInvocation() throws Exception {
        var prior=item(1,"1.0.0");
        var next=item(2,"1.0.1");
        var db=PersistentAntiRollbackStore.initialize(root.resolve("state"),1);
        var f=new Fixture();
        var operation=new MsiUpdateCommand(f,next,prior);
        byte[] original=Files.readAllBytes(prior.payload());
        f.exit=1603;
        f.absentAfterFatal=true;
        f.mutateAfterInstall=prior.payload();
        assertThrows(SecurityException.class,() -> db.installSignedPair(next,prior,key.getPublic(),clock,operation,false));
        byte[] marker=Files.readAllBytes(root.resolve(".state.pending"));
        Files.write(prior.payload(),original);
        f.mutateAfterInstall=null;
        assertThrows(SecurityException.class,() -> db.installSignedPair(next,prior,key.getPublic(),clock,operation,true));
        assertEquals(List.of(2L),f.attempts);
        assertArrayEquals(marker,Files.readAllBytes(root.resolve(".state.pending")));
        assertEquals(1,db.currentSequence());
    }

    @Test void alteredPackageCannotReachNativePreflight() throws Exception {
        var prior = item(1,"1.0.0");
        var next = item(2,"1.1.0");
        var db = PersistentAntiRollbackStore.initialize(root.resolve("state"), 1);
        var f = new Fixture();
        Files.writeString(next.payload(),"different");
        assertThrows(SecurityException.class, () -> db.installSignedPair(next,prior,key.getPublic(),clock,
                new MsiUpdateCommand(f,next,prior),false));
        assertTrue(f.attempts.isEmpty());
        assertFalse(f.transactionChecked);
        assertFalse(db.recoveryRequired());
    }

    @Test void refuseBundlesAtPreflightReplacementRecoveryAndConfirmation() throws Exception {
        var prior = item(1, "1.0.0");
        var next = item(2, "1.0.1");
        var db = PersistentAntiRollbackStore.initialize(root.resolve("state"), 1);
        var f = new Fixture();
        var operation = new MsiUpdateCommand(f, next, prior);
        f.bundled = true;
        assertThrows(IOException.class, () -> db.installSignedPair(next,prior,key.getPublic(),clock,operation,false));
        assertFalse(db.recoveryRequired());
        assertFalse(f.transactionChecked);
        f.bundled = false;
        operation.preflight();
        f.bundled = true;
        assertThrows(IOException.class, operation::applyAndCheck);
        assertThrows(IOException.class, operation::restoreAndCheck);
        assertThrows(IOException.class, operation::committedVersionPresent);
        assertTrue(f.attempts.isEmpty());
        f.bundled = false;
        f.exit = 3010;
        assertThrows(IOException.class, () -> db.installSignedPair(next,prior,key.getPublic(),clock,operation,false));
        f.installed = 0;
        f.bundled = true;
        assertThrows(IOException.class, () -> db.installSignedPair(next,prior,key.getPublic(),clock,operation,true));
        assertEquals(List.of(2L),f.attempts);
        assertTrue(db.recoveryRequired());
        assertEquals(1,db.currentSequence());
    }

    @Test void bundleDetectedDuringPriorLookupStopsBeforeJournaling() throws Exception {
        var prior = item(1, "1.0.0");
        var next = item(2, "1.0.1");
        var db = PersistentAntiRollbackStore.initialize(root.resolve("state"), 1);
        var f = new Fixture();
        f.bundleOnObservation = 1;
        var operation = new MsiUpdateCommand(f, next, prior);
        assertThrows(IOException.class, () -> db.installSignedPair(next, prior, key.getPublic(), clock, operation, false));
        assertTrue(f.attempts.isEmpty());
        assertFalse(db.recoveryRequired());
        assertEquals(1, db.currentSequence());
    }

    @Test void bundleDuringFinalProductLookupCannotCommitOrClearRecovery() throws Exception {
        var prior = item(1, "1.0.0");
        var next = item(2, "1.0.1");
        var db = PersistentAntiRollbackStore.initialize(root.resolve("state"), 1);
        var f = new Fixture();
        var operation = new MsiUpdateCommand(f, next, prior);
        // The prior was direct at preflight, but Burn appeared during the candidate check.
        f.bundleOnObservation = 2;
        assertThrows(IOException.class, () -> db.installSignedPair(next, prior, key.getPublic(), clock, operation, false));
        assertEquals(2, f.installed);
        assertEquals(1, db.currentSequence());
        assertTrue(db.recoveryRequired());
        Path pending = root.resolve(".state.pending");
        byte[] marker = Files.readAllBytes(pending);

        // A prior product match cannot finish recovery if ownership changes during observation.
        f.bundled = false;
        f.installed = 1;
        f.bundleOnObservation = f.observations + 1;
        assertThrows(IOException.class, () -> db.installSignedPair(next, prior, key.getPublic(), clock, operation, true));
        assertArrayEquals(marker, Files.readAllBytes(pending));
        assertEquals(1, db.currentSequence());
        assertEquals(List.of(2L), f.attempts);
        f.bundled = false;
        assertEquals(Outcome.RESTORED, db.installSignedPair(next, prior, key.getPublic(), clock, operation, true));
        assertFalse(db.recoveryRequired());
    }

    @Test void bundleDuringConfirmationRetainsAlreadyCommittedJournal() throws Exception {
        var prior = item(1, "1.0.0");
        var next = item(2, "1.0.1");
        var db = PersistentAntiRollbackStore.initialize(root.resolve("state"), 1);
        var f = new Fixture();
        var operation = new MsiUpdateCommand(f, next, prior);
        f.exit = 3010;
        assertThrows(IOException.class, () -> db.installSignedPair(next, prior, key.getPublic(), clock, operation, false));
        Path pending = root.resolve(".state.pending");
        byte[] marker = Files.readAllBytes(pending);
        assertEquals(Outcome.RESTORED, db.installSignedPair(next, prior, key.getPublic(), clock, operation, true));
        f.exit = 0;
        assertEquals(Outcome.COMMITTED, db.installSignedPair(next, prior, key.getPublic(), clock, operation, false));
        Files.write(pending, marker);
        FileVaultStore.restrictOwnerOnly(pending);
        f.bundleOnObservation = f.observations + 1;
        assertThrows(IOException.class, () -> db.installSignedPair(next, prior, key.getPublic(), clock, operation, true));
        assertArrayEquals(marker, Files.readAllBytes(pending));
        assertEquals(2, db.currentSequence());
        assertEquals(List.of(2L, 2L), f.attempts);
    }

    @Test void selectedJdkProcessBlocksMaintenanceNotReadOnlyInspection() throws Exception {
        var prior = item(1,"1.0.0");
        var next = item(2,"1.0.1");
        var db = PersistentAntiRollbackStore.initialize(root.resolve("state"),1);
        var f = new Fixture();
        var operation = new MsiUpdateCommand(f,next,prior);
        f.running = true;
        assertThrows(IOException.class, () -> db.installSignedPair(next,prior,key.getPublic(),clock,operation,false));
        assertFalse(db.recoveryRequired());
        assertTrue(f.attempts.isEmpty());
        assertFalse(f.transactionChecked);
        f.running = false;
        f.exit = 1603;
        f.runningAfterInstall = true;
        assertThrows(IOException.class, () -> db.installSignedPair(next,prior,key.getPublic(),clock,operation,false));
        assertEquals(List.of(2L), f.attempts);
        assertTrue(db.recoveryRequired());
        assertEquals(1, db.currentSequence());
        assertEquals(PersistentAntiRollbackStore.NativeRecoveryStep.CONFIRM_PREVIOUS,
                db.inspectNativeRecovery(next,prior,key.getPublic(),clock,operation::inspectRecovery));
        assertThrows(IOException.class, () -> db.installSignedPair(next,prior,key.getPublic(),clock,operation,true));
        f.installed = 0;
        assertThrows(IOException.class, () -> db.installSignedPair(next,prior,key.getPublic(),clock,operation,true));
        assertEquals(List.of(2L), f.attempts);
        f.running = false;
        f.runningAfterInstall = false;
        f.exit = 0;
        assertThrows(SecurityException.class,() -> db.installSignedPair(next,prior,key.getPublic(),clock,operation,true));
        assertTrue(db.recoveryRequired());
        f.installed = 1;
        assertEquals(Outcome.RESTORED,db.installSignedPair(next,prior,key.getPublic(),clock,operation,true));
        assertEquals(List.of(2L), f.attempts);
        assertFalse(db.recoveryRequired());

        f.runningAfterInstall = true;
        assertThrows(IOException.class, () -> db.installSignedPair(next,prior,key.getPublic(),clock,operation,false));
        assertEquals(2, f.installed);
        assertTrue(db.recoveryRequired());
        assertEquals(1, db.currentSequence());
        assertThrows(IOException.class, operation::committedVersionPresent);
        assertEquals(List.of(2L,2L),f.attempts);
    }

    @Test void processPathMatchesOnlySelectedInstallationTree() {
        Path home = root.resolve("OpenVeyra");
        Path target = home.resolve("jdk-17");
        for (String exe : List.of("app-jdk/bin/java.exe", "app-jdk/bin/javaw.exe", "mgmt-runtime/bin/java.exe"))
            assertTrue(WindowsMsi.underTarget(target, target.resolve(exe)));
        assertTrue(WindowsMsi.underTarget(target, target.resolve("app-jdk/../mgmt-runtime/bin/java.exe")));
        for (String other : List.of("jdk-8", "jdk-21", "jdk-170", "jdk-17-other"))
            assertFalse(WindowsMsi.underTarget(target, home.resolve(other).resolve("app-jdk/bin/java.exe")));
        assertFalse(WindowsMsi.underTarget(target, Path.of("java.exe")));
        if (LocalWindowsStudio.windows())
            assertTrue(WindowsMsi.underTarget(target, home.resolve("JDK-17").resolve("app-jdk/bin/java.exe")));
    }

    @Test void inspectPendingRecoveryNeverInstallsOrChangesProtectedState() throws Exception {
        var prior = item(1,"1.0.0");
        var next = item(2,"1.0.1");
        var db = PersistentAntiRollbackStore.initialize(root.resolve("state"),1);
        var f = new Fixture();
        var operation = new MsiUpdateCommand(f,next,prior);
        var candidateKey = key.getPublic();
        assertThrows(SecurityException.class, () -> db.inspectNativeRecovery(next,prior,candidateKey,clock,operation::inspectRecovery));
        f.exit = 3010;
        assertThrows(IOException.class, () -> db.installSignedPair(next,prior,candidateKey,clock,operation,false));
        Path journal = root.resolve(".state.pending");
        byte[] intent = Files.readAllBytes(journal), state = Files.readAllBytes(root.resolve("state"));
        assertEquals(PersistentAntiRollbackStore.NativeRecoveryStep.CONFIRM_PREVIOUS,
                db.inspectNativeRecovery(next,prior,candidateKey,clock,operation::inspectRecovery));
        f.installed = 0;
        assertThrows(SecurityException.class,() ->
                db.inspectNativeRecovery(next,prior,candidateKey,clock,operation::inspectRecovery));
        f.bundled = true;
        assertThrows(IOException.class, () -> db.inspectNativeRecovery(next,prior,candidateKey,clock,operation::inspectRecovery));
        f.bundled = false;
        f.installed = 2;
        assertThrows(SecurityException.class, () -> db.inspectNativeRecovery(next,prior,candidateKey,clock,operation::inspectRecovery));
        f.installed = 1;
        f.sameCode = true;
        assertThrows(SecurityException.class, () -> db.inspectNativeRecovery(next,prior,candidateKey,clock,operation::inspectRecovery));
        f.sameCode = false;
        byte[] payload = Files.readAllBytes(next.payload());
        Files.writeString(next.payload(),"different");
        assertThrows(SecurityException.class, () -> db.inspectNativeRecovery(next,prior,candidateKey,clock,operation::inspectRecovery));
        Files.write(next.payload(),payload);
        assertThrows(SecurityException.class, () -> db.inspectNativeRecovery(next,prior,candidateKey,
                Clock.offset(clock,Duration.ofHours(2)),operation::inspectRecovery));
        assertThrows(SecurityException.class, () -> db.inspectNativeRecovery(next,prior,candidateKey,clock,
                phase -> PersistentAntiRollbackStore.NativeRecoveryStep.CONFIRM_COMMITTED));
        Files.writeString(journal,"private invalid transaction");
        assertThrows(SecurityException.class, () -> db.inspectNativeRecovery(next,prior,candidateKey,clock,operation::inspectRecovery));
        Files.write(journal,intent);
        assertArrayEquals(intent,Files.readAllBytes(journal));
        assertArrayEquals(state,Files.readAllBytes(root.resolve("state")));
        assertEquals(List.of(2L),f.attempts);

        // Simulate the journal surviving exactly after committing the new floor.
        assertEquals(Outcome.RESTORED,db.installSignedPair(next,prior,candidateKey,clock,operation,true));
        f.exit = 0;
        assertEquals(Outcome.COMMITTED,db.installSignedPair(next,prior,candidateKey,clock,operation,false));
        Files.write(journal,intent);
        FileVaultStore.restrictOwnerOnly(journal);
        assertEquals(PersistentAntiRollbackStore.NativeRecoveryStep.CONFIRM_COMMITTED,
                db.inspectNativeRecovery(next,prior,candidateKey,clock,operation::inspectRecovery));
        f.installed = 1;
        assertThrows(SecurityException.class, () -> db.inspectNativeRecovery(next,prior,candidateKey,clock,operation::inspectRecovery));
        f.installed = 0;
        assertThrows(SecurityException.class, () -> db.inspectNativeRecovery(next,prior,candidateKey,clock,operation::inspectRecovery));
        assertEquals(2,db.currentSequence());
        assertArrayEquals(intent,Files.readAllBytes(journal));
        assertEquals(List.of(2L,2L),f.attempts);
    }

    @Test void inspectRefusesContradictoryObservationsAndArguments() {
        var phase = PersistentAntiRollbackStore.RecoveryPhase.RESTORE_PREVIOUS;
        for (Presence next : Presence.values()) for (Presence prior : Presence.values()) {
            if (next == Presence.OTHER && prior == Presence.EXACT)
                continue;
            assertThrows(SecurityException.class, () -> MsiUpdateCommand.inspectPresence(phase,next,prior));
        }
        var output = new ByteArrayOutputStream();
        var stream = new PrintStream(output);
        for (String args : List.of("inspect-msi","inspect-msi 22 key","inspect-msi 21 ../private",
                "inspect-msi 21 key --confirm-offline","inspect-msi 21 key --json extra"))
            assertEquals(2,OpenVeyraCli.run(("update " + args).split(" "),stream,stream));
        if (!LocalWindowsStudio.windows())
            assertEquals(2,OpenVeyraCli.run("update inspect-msi 21 key --json".split(" "),stream,stream));
        assertFalse(output.toString().contains("private"));
    }

    @Test void bundleIdentityIsDifferentForEachSupportedMajorAndNotCallerSupplied() {
        for (String major : List.of("8","11","17","21","25"))
            assertEquals(String.format(Locale.ROOT,"{D4B2C9A1-5A18-4F6D-9B72-3C8C4E12%04d}", Integer.parseInt(major)),
                    WindowsMsi.bundleCode(major));
        var output = new ByteArrayOutputStream();
        var stream = new PrintStream(output);
        for (String args : List.of("bundle-status","bundle-status 22","bundle-status 21 --install",
                "bundle-status 21 --json extra","bundle-status arbitrary"))
            assertEquals(2, OpenVeyraCli.run(("update " + args).split(" "), stream, stream));
        assertFalse(output.toString().contains("arbitrary"));
    }
}
