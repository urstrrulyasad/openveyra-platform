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
        installed((id,product,version,digest) -> {
            calls.add(id);
            assertEquals("{BBBBBBBB-1111-2222-3333-000000000001}",product);
            assertEquals("1.0.0",version);
            assertEquals(hash(original.resolve("engine.exe")),digest);
        });
        assertEquals(List.of("{AAAAAAAA-1111-2222-3333-000000000001}"),calls);
        assertEquals(before,store.snapshot());
        assertThrows(SecurityException.class,() -> installed((a,b,c,d) -> {throw new SecurityException();}));
        assertThrows(SecurityException.class,() -> installed((a,b,c,d) -> store.revokeKey("fixture")));
        assertFalse(store.recoveryRequired());
    }

    @Test void noSystemProbeForTamperedRecordsOrFiles() throws Exception {
        for (Path dir : List.of(original,replacement)) {
            Path file = dir.resolve("engine.exe");
            byte[] saved = Files.readAllBytes(file);
            Files.writeString(file,"wrong");
            assertThrows(SecurityException.class,() -> installed((a,b,c,d) -> fail("unexpected system query")));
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
}
