package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.security.FileVaultStore;
import org.openveyra.security.PersistentAntiRollbackStore;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import static org.junit.jupiter.api.Assertions.*;

class UpdatePairTest {
    @TempDir Path dir;
    private final ByteArrayOutputStream output = new ByteArrayOutputStream();
    private int verify(Path next, Path prior, String keyId) {
        output.reset();
        var out = new PrintStream(output);
        return OpenVeyraCli.run(new String[]{"update","verify-pair",next.toString(),prior.toString(),
                dir.resolve("release.der").toString(),keyId,dir.resolve("state").toString(),"--json"},out,out);
    }
    private Path stage(String name, int sequence, KeyPair pair, Instant expiry) throws Exception {
        Path folder = Files.createDirectory(dir.resolve(name));
        Path payload = Files.writeString(folder.resolve("payload.bin"),name);
        FileVaultStore.restrictOwnerOnly(payload);
        String digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(payload)));
        Files.writeString(folder.resolve("manifest.txt"),OfflineUpdateSmoke.signed(pair,digest,sequence,expiry,"release"));
        return folder;
    }
    @Test void bothFilesMustAuthenticateAtTheCurrentFloorWithoutActivation() throws Exception {
        var pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        Files.write(dir.resolve("release.der"),pair.getPublic().getEncoded());
        var store = PersistentAntiRollbackStore.initialize(dir.resolve("state"),5);
        var future = Instant.now().plusSeconds(3600);
        Path prior = stage("prior",5,pair,future), next = stage("next",6,pair,future);
        var before = store.snapshot();
        assertEquals(0,verify(next,prior,"release"));
        assertTrue(output.toString().contains("\"pairVerified\":true"));
        assertTrue(output.toString().contains("\"activated\":false"));
        assertEquals(2,verify(prior,next,"release"));
        assertEquals(2,verify(next,next,"release"));
        assertEquals(2,verify(next,prior,"wrong-key"));
        assertEquals(2,verify(next,stage("older",4,pair,future),"release"));
        assertEquals(2,verify(next,stage("expired",5,pair,Instant.now().minusSeconds(1)),"release"));
        Path marker = Files.writeString(dir.resolve(".state.pending"),"interrupted");
        assertEquals(2,verify(next,prior,"release"));
        assertEquals("interrupted", Files.readString(marker));
        Files.delete(marker);
        Files.writeString(prior.resolve("payload.bin"),"corrupt");
        assertEquals(2,verify(next,prior,"release"));
        Files.writeString(prior.resolve("payload.bin"),"prior");
        Files.writeString(next.resolve("payload.bin"),"corrupt");
        assertEquals(2,verify(next,prior,"release"));
        Files.writeString(next.resolve("payload.bin"),"next");
        assertEquals(before,store.snapshot());
        assertFalse(store.recoveryRequired());
        assertEquals(0,verify(next,prior,"release"));
        store.revokeKey("release");
        assertEquals(2,verify(next,prior,"release"));
        assertFalse(output.toString().contains(dir.toString()));
    }
}
