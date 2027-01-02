package org.openveyra.cli;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.security.FileVaultStore;
import org.openveyra.security.PersistentAntiRollbackStore;
import org.openveyra.security.UpdateVerifier.Manifest;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.time.Instant;
import java.time.Clock;
import java.time.ZoneOffset;
import java.io.IOException;

import static org.openveyra.security.PersistentAntiRollbackStore.BundleStep.*;
import static org.openveyra.security.PersistentAntiRollbackStore.RecoveryPhase.*;
import org.openveyra.security.PersistentAntiRollbackStore.BundleStep;
import java.util.*;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.*;

class BundleEvidenceTest {
    @TempDir Path root;
    private KeyPair key;
    private PersistentAntiRollbackStore store;
    private Path original, replacement;

    @BeforeEach void init() throws Exception {
        key = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        Files.write(root.resolve("release.der"),key.getPublic().getEncoded());
        store = PersistentAntiRollbackStore.initialize(root.resolve("state"),1);
        original = stage(1, "1.0.0", UnaryOperator.identity());
        replacement = stage(2, "1.1.0", UnaryOperator.identity());
    }
    private static String hash(Path p) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(p)));
    }

    private Path stage(int seq, String version, UnaryOperator<String> edit) throws Exception {
        Path dir = Files.createTempDirectory(root,"synthetic");
        String record = "OPENVEYRA_BURN_V1\njdkMajor=21\nversion=" + version + "\n"
                + "bundleUpgradeCode={D4B2C9A1-5A18-4F6D-9B72-3C8C4E120021}\n"
                + "msiUpgradeCode={D4B2C9A0-5A18-4F6D-9B72-3C8C4E120021}\n"
                + "bundleId={AAAAAAAA-1111-2222-3333-00000000000" + seq + "}\n"
                + "productCode={BBBBBBBB-1111-2222-3333-00000000000" + seq + "}\n"
                + "bundleSha256=" + hash(Files.writeString(dir.resolve("bundle.exe"),"bundle "+seq)) + "\n"
                + "engineSha256=" + hash(Files.writeString(dir.resolve("engine.exe"),"engine")) + "\n"
                + "msiSha256=" + hash(Files.writeString(dir.resolve("embedded.msi"),"msi "+seq)) + "\n";
        var payload = Files.writeString(dir.resolve("payload.bin"),edit.apply(record));
        FileVaultStore.restrictOwnerOnly(payload);
        var expiry = Instant.now().plusSeconds(3600);
        var manifest = new Manifest("openveyra",seq,version,"fixture",hash(payload),expiry,"");
        Signature signature = Signature.getInstance("Ed25519");
        signature.initSign(key.getPrivate());
        signature.update(manifest.canonicalBytes());
        Files.writeString(dir.resolve("manifest.txt"),"product=openveyra\nkeyId=fixture\nversionLabel=" + version
                + "\nversionSequence=" + seq + "\npayloadSha256=" + hash(payload) + "\nexpiresAtEpochMs="
                + expiry.toEpochMilli() + "\nsignatureBase64=" + Base64.getEncoder().encodeToString(signature.sign()) + "\n");
        return dir;
    }

    private void check(boolean valid, String major, Path next) {
        var log = new ByteArrayOutputStream();
        var out = new PrintStream(log);
        assertEquals(valid ? 0 : 2,OpenVeyraCli.run(new String[]{"update","verify-bundle-pair",major,next.toString(),
                original.toString(),root.resolve("release.der").toString(),"fixture",root.resolve("state").toString(),
                "--json"},out,out));
        assertEquals("{\"bundleEvidenceVerified\":" + valid
                + ",\"installedStateChecked\":false,\"activated\":false}",log.toString().strip());
    }

    @Test void verifyBothRecordsWithoutInstallingOrChangingState() throws Exception {
        var before = store.snapshot();
        check(true,"21",replacement);
        check(false,"17",replacement);
        check(false,"21",original);
        check(false,"21",stage(2,"0.9.9",UnaryOperator.identity()));
        assertEquals(before,store.snapshot());
        assertFalse(store.recoveryRequired());
        store.revokeKey("fixture");
        check(false,"21",replacement);
    }

    @Test void rejectMismatchInEitherRecordOrAnyRetainedArtifact() throws Exception {
        for (Path dir : List.of(original,replacement)) {
            for (String name : List.of("bundle.exe","engine.exe","embedded.msi","payload.bin")) {
                Path file = dir.resolve(name);
                byte[] saved = Files.readAllBytes(file);
                Files.writeString(file,"changed");
                check(false,"21",replacement);
                Files.write(file,saved);
            }
        }
        check(true,"21",replacement);
        Files.delete(original.resolve("engine.exe"));
        check(false,"21",replacement);
    }

    @Test void refuseEvenCorrectlySignedAmbiguousIdentitiesAndExtraData() throws Exception {
        for (UnaryOperator<String> change : List.<UnaryOperator<String>>of(
                text -> text + "extra=1\n", text -> text.replace("jdkMajor=21","jdkMajor=17"),
                text -> text.replace("D4B2C9A1","D4B2C9A0"), text -> text.replace("1.1.0","1.0.0"),
                text -> text.replace("BBBBBBBB","AAAAAAAA"), text -> text.replace("000000000002","000000000001"),
                text -> text.replace("engineSha256=", "bundleSha256="),text -> text.replace("\n","\r\n")))
            check(false,"21",stage(2, "1.1.0",change));
    }

    private void installed(BundleEvidence.InstalledCheck check) throws Exception {
        BundleEvidence.verifyPair("21",replacement,original,root.resolve("release.der"),"fixture",
                root.resolve("state"),java.time.Clock.systemUTC(),check);
    }

    @Test void onlyTheAuthenticatedPriorRecordSelectsTheInstalledState() throws Exception {
        var before = store.snapshot();
        var calls = new ArrayList<String>();
        installed((pair,candidate) -> {
            assertFalse(candidate);
            var prior = pair.previous();
            calls.add(prior.bundle());
            assertEquals("{BBBBBBBB-1111-2222-3333-000000000001}",prior.product());
            assertEquals("1.0.0",prior.version());
            assertEquals(hash(original.resolve("engine.exe")),prior.engine());
        });
        assertEquals(List.of("{AAAAAAAA-1111-2222-3333-000000000001}"),calls);
        assertEquals(before,store.snapshot());
        assertThrows(SecurityException.class,() -> installed((pair,candidate) -> {throw new SecurityException();}));
        assertThrows(SecurityException.class,() -> installed((pair,candidate) -> store.revokeKey("fixture")));
        assertFalse(store.recoveryRequired());
    }

    @Test void noSystemProbeForTamperedRecordsOrFiles() throws Exception {
        for (Path dir : List.of(original,replacement)) {
            Path file = dir.resolve("engine.exe");
            byte[] saved = Files.readAllBytes(file);
            Files.writeString(file,"wrong");
            assertThrows(SecurityException.class,() -> installed((pair,candidate) -> fail("unexpected system query")));
            Files.write(file,saved);
        }
    }

    @Test void cachePathComesOnlyFromFixedIdentityAndCanonicalVersion() {
        for (String major : List.of("8","11","17","21","25"))
            assertEquals("DEV-BUNDLED-NOT-FOR-RELEASE-openveyra-0.1.1-jdk" + major + "-windows-x64.exe",
                    WindowsMsi.cacheLeaf(major,"0.1.1"));
        for (String version : List.of("1.1.0.0","1.1.0/other","01.1.0","1.2.65536"))
            assertThrows(IllegalArgumentException.class,() -> WindowsMsi.cacheLeaf("8",version));
        assertThrows(IllegalArgumentException.class,() -> WindowsMsi.cacheLeaf("8\\oops","1.0.0"));
        var result = new ByteArrayOutputStream();
        var out = new PrintStream(result);
        assertEquals(2,OpenVeyraCli.run(new String[]{"update","verify-installed-bundle","21","../key","--json"},out,out));
        assertEquals("{\"installedBundleMatched\":false,\"activated\":false}",result.toString().strip());
    }

    private void reconcile(BundleStep step, BundleEvidence.InstalledCheck check) throws Exception {
        BundleEvidence.reconcile(step,"21",replacement,original,root.resolve("release.der"),"fixture",
                root.resolve("state"),Clock.systemUTC(),check);
    }

    private BundleEvidence.InstalledCheck installedVersion(int sequence) {
        return (pair,candidate) -> {
            var expected = candidate ? pair.candidate() : pair.previous();
            if (!expected.bundle().equals("{AAAAAAAA-1111-2222-3333-00000000000" + sequence + "}")
                    || !expected.product().equals("{BBBBBBBB-1111-2222-3333-00000000000" + sequence + "}")
                    || !expected.version().equals(sequence == 1 ? "1.0.0" : "1.1.0")
                    || !expected.engine().equals(hash((sequence == 1 ? original : replacement).resolve("engine.exe"))))
                throw new IOException("Not the expected installed product");
        };
    }

    @Test void bindBothDatabaseQueriesToTheSignedPairBeforeCheckingTheInstalledCopy() throws Exception {
        installed((pair,candidate) -> {
            var calls = new ArrayList<String>();
            String oldHash = hash(original.resolve("embedded.msi"));
            String newHash = hash(replacement.resolve("embedded.msi"));
            WindowsMsi.matchDatabases(pair, (stage, identity, rollback) -> {
                calls.add(stage + ":" + identity.version() + ":" + rollback);
                assertEquals(stage.equals("previous") ? oldHash : newHash, identity.msi());
                return identity.product();
            });
            assertEquals(List.of("previous:1.0.0:false","candidate:1.1.0:true"), calls);
        });
    }

    @Test void wrongMsiInEitherRoleOrFailedTransactionCheckCannotAdvanceTheJournal() throws Exception {
        for (String stage : List.of("previous","candidate")) {
            assertThrows(IOException.class, () -> reconcile(PREPARE, (pair,candidate) ->
                    WindowsMsi.matchDatabases(pair, (name, identity, rollback) ->
                            name.equals(stage) ? "{AAAAAAAA-1111-2222-3333-000000000009}" : identity.product())));
            assertFalse(store.recoveryRequired());
        }
        reconcile(PREPARE,installedVersion(1));
        assertThrows(IOException.class, () -> reconcile(CONFIRM_CANDIDATE, (pair,candidate) ->
                WindowsMsi.matchDatabases(pair, (name,identity,rollback) -> {
                    if (rollback) throw new IOException("unsafe upgrade sequence");
                    return identity.product();
                })));
        assertEquals(BUNDLE_PENDING,store.recoveryStatus().phase());
        assertEquals(1,store.currentSequence());
    }

    @Test void requireOneExactConsistentMsiRole() {
        var exact = MsiUpdateCommand.Presence.EXACT;
        var other = MsiUpdateCommand.Presence.OTHER;
        for (var next : MsiUpdateCommand.Presence.values()) {
            for (var prior : MsiUpdateCommand.Presence.values()) {
                if (next == exact && prior == other) assertEquals(CONFIRM_CANDIDATE,WindowsMsi.installedRole(next,prior));
                else if (next == other && prior == exact) assertEquals(CONFIRM_PREVIOUS,WindowsMsi.installedRole(next,prior));
                else assertThrows(SecurityException.class, () -> WindowsMsi.installedRole(next,prior));
            }
        }
    }

    private BundleStep inspect(BundleEvidence.InstalledProbe probe) throws Exception {
        return BundleEvidence.inspectPending("21",root,"fixture",Clock.systemUTC(),probe);
    }

    @Test void inspectWithoutCommittingOrCancellingEvenAfterInterruptedCleanup() throws Exception {
        original = Files.move(original,root.resolve("previous"));
        replacement = Files.move(replacement,root.resolve("candidate"));
        assertThrows(SecurityException.class, () -> inspect(pair -> fail("no journal")));
        reconcile(PREPARE,installedVersion(1));
        Path pending = root.resolve(".state.pending");
        byte[] marker = Files.readAllBytes(pending);
        assertEquals(CONFIRM_PREVIOUS, inspect(pair -> {
            installedVersion(1).verify(pair,false);
            return CONFIRM_PREVIOUS;
        }));
        assertEquals(CONFIRM_CANDIDATE, inspect(pair -> {
            installedVersion(2).verify(pair,true);
            return CONFIRM_CANDIDATE;
        }));
        assertThrows(SecurityException.class, () -> inspect(pair -> PREPARE));
        assertThrows(IOException.class, () -> inspect(pair -> { throw new IOException("unknown"); }));
        assertArrayEquals(marker,Files.readAllBytes(pending));
        assertEquals(1,store.currentSequence());

        reconcile(CONFIRM_CANDIDATE,installedVersion(2));
        FileVaultStore.restrictOwnerOnly(Files.write(pending,marker));
        assertThrows(SecurityException.class, () -> inspect(pair -> CONFIRM_PREVIOUS));
        assertEquals(CONFIRM_CANDIDATE,inspect(pair -> CONFIRM_CANDIDATE));
        assertEquals(2,store.currentSequence());
        assertArrayEquals(marker,Files.readAllBytes(pending));
    }

    @Test void inspectRefusesUntrustedEvidenceBeforeNativeProbe() throws Exception {
        original = Files.move(original,root.resolve("previous"));
        replacement = Files.move(replacement,root.resolve("candidate"));
        reconcile(PREPARE,installedVersion(1));
        Files.writeString(replacement.resolve("engine.exe"),"changed");
        assertThrows(SecurityException.class, () -> inspect(pair -> fail("changed engine")));
        Files.writeString(replacement.resolve("engine.exe"),"engine");
        store.revokeKey("fixture");
        assertThrows(SecurityException.class, () -> inspect(pair -> fail("revoked key")));
        assertTrue(store.recoveryRequired());
        assertEquals(1,store.currentSequence());
    }

    @Test void inspectRejectsCallerPathsAndReturnsOnlyManualReview() {
        var output = new ByteArrayOutputStream();
        assertEquals(2,OpenVeyraCli.run(new String[]{"update","inspect-bundle","21","--state","--json"},
                new PrintStream(output),System.err));
        assertEquals("{\"nextAction\":\"MANUAL_REVIEW\",\"activated\":false,\"journalChanged\":false}",
                output.toString().trim());
    }

    @Test void onlyAdvanceAfterExactCandidateAndRecoverInterruptedCleanup() throws Exception {
        assertThrows(IOException.class,() -> reconcile(PREPARE,installedVersion(2)));
        assertFalse(store.recoveryRequired());
        reconcile(PREPARE,installedVersion(1));
        byte[] marker = Files.readAllBytes(root.resolve(".state.pending"));
        assertEquals(BUNDLE_PENDING,store.recoveryStatus().phase());
        assertEquals(1,store.currentSequence());
        assertThrows(SecurityException.class,() -> store.advanceSequence(3));
        assertThrows(SecurityException.class,() -> reconcile(PREPARE,installedVersion(1)));
        assertThrows(IOException.class,() -> reconcile(CONFIRM_CANDIDATE,installedVersion(1)));
        assertThrows(IOException.class,() -> reconcile(CONFIRM_PREVIOUS,installedVersion(2)));
        assertArrayEquals(marker,Files.readAllBytes(root.resolve(".state.pending")));
        reconcile(CONFIRM_CANDIDATE,installedVersion(2));
        assertEquals(2,store.currentSequence());
        assertFalse(store.recoveryRequired());

        // Reconstruct the crash window after the floor was persisted and before marker deletion.
        FileVaultStore.restrictOwnerOnly(Files.write(root.resolve(".state.pending"),marker));
        assertEquals(BUNDLE_COMMITTED,store.recoveryStatus().phase());
        assertThrows(SecurityException.class,() -> reconcile(CONFIRM_PREVIOUS,installedVersion(1)));
        assertThrows(IOException.class,() -> reconcile(CONFIRM_CANDIDATE,installedVersion(1)));
        reconcile(CONFIRM_CANDIDATE,installedVersion(2));
        assertEquals(2,store.currentSequence());
        assertFalse(store.recoveryRequired());
    }

    @Test void normalCancellationPreservesPriorFloorAndRejectsReplay() throws Exception {
        reconcile(PREPARE,installedVersion(1));
        check(false,"21",replacement);
        reconcile(CONFIRM_PREVIOUS,installedVersion(1));
        assertEquals(CLEAR,store.recoveryStatus().phase());
        assertEquals(1,store.currentSequence());
        assertThrows(SecurityException.class,() -> reconcile(CONFIRM_PREVIOUS,installedVersion(1)));
        assertThrows(SecurityException.class,() -> reconcile(CONFIRM_CANDIDATE,installedVersion(2)));
    }

    @Test void keepJournalOnExpirySubstitutionChangedArtifactOrRevocation() throws Exception {
        reconcile(PREPARE,installedVersion(1));
        var never = (BundleEvidence.InstalledCheck)(pair,candidate) -> fail("must not probe");
        Path state = root.resolve("state"), marker = root.resolve(".state.pending");
        byte[] saved = Files.readAllBytes(marker);
        assertThrows(SecurityException.class,() -> BundleEvidence.reconcile(CONFIRM_CANDIDATE,"21",replacement,
                original,root.resolve("release.der"),"fixture",state,
                Clock.fixed(Instant.now().plusSeconds(7200), ZoneOffset.UTC),never));
        Path actual = replacement;
        replacement = stage(2,"1.2.0",UnaryOperator.identity());
        assertThrows(SecurityException.class,() -> reconcile(CONFIRM_CANDIDATE,never));
        replacement = actual;
        Path file = replacement.resolve("engine.exe");
        Files.writeString(file,"wrong");
        assertThrows(SecurityException.class,() -> reconcile(CONFIRM_CANDIDATE,never));
        Files.writeString(file,"engine");
        store.revokeKey("fixture");
        assertEquals(MANUAL_REVIEW,store.recoveryStatus().phase());
        assertThrows(SecurityException.class,() -> reconcile(CONFIRM_PREVIOUS,never));
        assertArrayEquals(saved,Files.readAllBytes(marker));
        assertEquals(1,store.currentSequence());
    }

    @Test void refuseDirectInstallerMarkerAndChangedEvidenceDuringInspection() throws Exception {
        String hash = "a".repeat(64);
        Path marker = root.resolve(".state.pending");
        byte[] bytes = Files.readAllBytes(replacement.resolve("payload.bin"));
        assertThrows(SecurityException.class,() -> reconcile(PREPARE,
                (pair,candidate) -> Files.writeString(replacement.resolve("payload.bin"),"changed")));
        assertFalse(Files.exists(marker));
        Files.write(replacement.resolve("payload.bin"),bytes);
        FileVaultStore.restrictOwnerOnly(Files.writeString(marker,"1:"+hash+"\n2:"+hash+"\nfixture\n"));
        assertEquals(LEGACY_NATIVE,store.recoveryStatus().phase());
        assertThrows(SecurityException.class,() -> reconcile(CONFIRM_PREVIOUS,installedVersion(1)));
        assertTrue(store.recoveryRequired());
        FileVaultStore.restrictOwnerOnly(Files.writeString(marker,"1:"+hash+"\n2:"+hash+"\nfixture\nNATIVE_V2:"+hash+"\n"));
        assertEquals(RESTORE_PREVIOUS,store.recoveryStatus().phase());
        assertThrows(SecurityException.class,() -> reconcile(CONFIRM_PREVIOUS,installedVersion(1)));
        assertTrue(store.recoveryRequired());
    }

    @Test void refuseRetainedChainChangesAfterInstalledProbeAtEveryBoundary() throws Exception {
        original = Files.move(original,root.resolve("previous"));
        replacement = Files.move(replacement,root.resolve("candidate"));
        Path marker = root.resolve(".state.pending");
        // A separately maintained sibling floor must not be touched.
        var sibling = PersistentAntiRollbackStore.initialize(root.resolve("state17"),7);
        var siblingBefore = sibling.snapshot();
        for (Path directory : List.of(original,replacement)) {
            for (String name : List.of("bundle.exe","engine.exe","embedded.msi")) {
                Path file = directory.resolve(name);
                byte[] retained = Files.readAllBytes(file);
                assertThrows(SecurityException.class, () -> installed((pair,candidate) ->
                        Files.writeString(file,"changed during installed query")));
                Files.write(file,retained);
                assertThrows(SecurityException.class, () -> reconcile(PREPARE,(pair,candidate) ->
                        Files.writeString(file,"changed during prepare")));
                assertFalse(Files.exists(marker));
                Files.write(file,retained);

                reconcile(PREPARE,installedVersion(1));
                byte[] pending = Files.readAllBytes(marker);
                assertThrows(SecurityException.class, () -> inspect(pair -> {
                    Files.writeString(file,"changed during inspection");
                    return CONFIRM_CANDIDATE;
                }));
                Files.write(file,retained);
                for (BundleStep action : List.of(CONFIRM_CANDIDATE,CONFIRM_PREVIOUS)) {
                    assertThrows(SecurityException.class, () -> reconcile(action,(pair,candidate) ->
                            Files.writeString(file,"changed during confirmation")));
                    Files.write(file,retained);
                    assertArrayEquals(pending,Files.readAllBytes(marker));
                    assertEquals(1,store.currentSequence());
                }
                reconcile(CONFIRM_PREVIOUS,installedVersion(1));
                assertFalse(Files.exists(marker));
                assertEquals(siblingBefore,sibling.snapshot());
                assertFalse(sibling.recoveryRequired());
            }
        }
        reconcile(PREPARE,installedVersion(1));
        byte[] pending = Files.readAllBytes(marker);
        reconcile(CONFIRM_CANDIDATE,installedVersion(2));
        FileVaultStore.restrictOwnerOnly(Files.write(marker,pending));
        assertThrows(SecurityException.class, () -> reconcile(CONFIRM_CANDIDATE,(pair,candidate) ->
                Files.writeString(replacement.resolve("bundle.exe"),"changed during committed cleanup")));
        assertEquals(2,store.currentSequence());
        assertArrayEquals(pending,Files.readAllBytes(marker));
        assertEquals(siblingBefore,sibling.snapshot());
    }

    @Test void noImplicitMaintenanceOrCallerPaths() {
        var bytes = new ByteArrayOutputStream();
        var out = new PrintStream(bytes);
        for (String action : List.of("prepare-bundle","confirm-bundle","confirm-bundle-rollback")) {
            assertEquals(2,OpenVeyraCli.run(new String[]{"update",action,"21","fixture"},out,out));
            assertEquals(2,OpenVeyraCli.run(new String[]{"update",action,"21","fixture","--json"},out,out));
            assertEquals(2,OpenVeyraCli.run(new String[]{"update",action,"21","../key","--confirm-offline"},out,out));
        }
        assertFalse(bytes.toString().contains("../key"));
    }
}
