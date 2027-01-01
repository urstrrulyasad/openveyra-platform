package org.openveyra.cli;

import org.openveyra.security.UpdateVerifier;
import org.openveyra.security.PersistentAntiRollbackStore;
import org.openveyra.security.FileVaultStore;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.time.Instant;
import java.time.Clock;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;

/** Uses real generated Ed25519 keys and CLI paths; callable without Maven for contributor smoke tests. */
final class OfflineUpdateSmoke {
    private static final Instant NOW = Instant.parse("2027-01-01T00:00:00Z");

    public static void main(String[] args) throws Exception {
        Path temp = Files.createTempDirectory("openveyra-update-smoke-");
        try { exercise(temp); System.out.println("Signed update smoke: protected state and staging assertions passed."); }
        finally {
            try (var paths = Files.walk(temp)) {
                for (Path path : paths.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(path);
            }
        }
    }

    static void exercise(Path temp) throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        Path payload = Files.writeString(temp.resolve("source.bin"), "test-only installer bytes");
        String digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(payload)));
        Path key = Files.write(temp.resolve("public.der"), pair.getPublic().getEncoded());
        Path state = temp.resolve("state.txt");
        PersistentAntiRollbackStore.initialize(state, 1);
        Path manifest = temp.resolve("manifest.txt");
        String good = signed(pair, digest, 2, NOW.plusSeconds(600), "key-1");
        Files.writeString(manifest, good);
        List<String> command = List.of("update", "--verify-signed", "--manifest", manifest.toString(), "--payload",
                payload.toString(), "--public-key", key.toString(), "--key-id", "key-1", "--state", state.toString(), "--json");
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        var output = new PrintStream(bytes);
        check(run(command, output) == 0, "valid manifest");
        check(bytes.toString().contains("\"authenticated\":true"), "authenticated output");
        check(bytes.toString().contains("\"protectedState\":true"), "protected state output");
        Path raw = Files.writeString(temp.resolve("raw.txt"), "seq=1\n");
        var rawCommand = new ArrayList<>(command);
        rawCommand.set(rawCommand.indexOf("--state")+1, raw.toString());
        check(run(rawCommand, output) == 2, "unprovisioned state refused");
        check(run(with(rawCommand,"--snapshot-only"), output) == 0, "explicit read-only legacy snapshot allowed");
        check(run(with(rawCommand,"--snapshot-only","--stage",temp.resolve("unsafe-stage").toString()), output) == 2,
                "snapshot-only cannot publish");
        Path staged = temp.resolve("staged");
        var stage = with(command, "--stage", staged.toString());
        check(run(stage, output) == 0, "valid stage");
        check(Files.mismatch(payload, staged.resolve("payload.bin")) == -1, "stage exact bytes");
        check(Files.readString(staged.resolve("manifest.txt")).equals(good), "stage exact manifest");
        check(Files.readString(state).equals("seq=1\n"), "no anti-rollback state mutation");
        check(run(stage, output) == 2, "no stage overwrite");
        // The current clock is checked again after hashing, before publication.
        Path expiredStage = temp.resolve("expired-during-verification");
        var advancingClock = new Clock() {
            private final AtomicInteger calls = new AtomicInteger();
            @Override public ZoneId getZone() { return ZoneOffset.UTC; }
            @Override public Clock withZone(ZoneId zone) { return this; }
            @Override public Instant instant() { return calls.getAndIncrement() == 0 ? NOW : NOW.plusSeconds(601); }
        };
        check(OfflineUpdateCommand.run(with(command, "--stage", expiredStage.toString()).toArray(String[]::new),
                output, output, advancingClock) == 2 && !Files.exists(expiredStage),
                "expired during hash never published");

        Files.writeString(manifest, good + "keyId=key-1\n");
        check(run(command, output) == 2, "duplicate field");
        Files.writeString(manifest, signed(pair, digest, 1, NOW.plusSeconds(600), "key-1"));
        check(run(command, output) == 2, "replay");
        Files.writeString(manifest, signed(pair, digest, 2, NOW.minusSeconds(1), "key-1"));
        check(run(command, output) == 2, "expiry");
        Files.writeString(manifest, signed(pair, digest, 2, NOW.plusSeconds(600), "key-2"));
        check(run(command, output) == 2, "wrong expected key ID");
        Files.writeString(manifest, good);
        Path revoked = temp.resolve("revoked-state");
        var store = PersistentAntiRollbackStore.initialize(revoked, 1);
        store.revokeKey("key-1");
        var revokedCommand = new ArrayList<>(command);
        revokedCommand.set(revokedCommand.indexOf("--state")+1, revoked.toString());
        check(run(revokedCommand, output) == 2, "revoked key");
        check(run(with(revokedCommand, "--stage", temp.resolve("revoked-stage").toString()), output) == 2, "revoked key cannot publish");
        Files.writeString(state, "seq=1\nseq=0\n");
        check(run(command, output) == 2, "ambiguous state");
        Files.delete(state);
        check(run(command, output) == 2, "missing trusted state");
        Files.writeString(state, "seq=1\n");
        FileVaultStore.restrictOwnerOnly(state);
        Files.writeString(payload, "tampered content");
        Path refused = temp.resolve("refused");
        check(run(with(command, "--stage", refused.toString()), output) == 2 && !Files.exists(refused), "tampered payload never published");
        Files.writeString(payload, "test-only installer bytes");
        Files.writeString(manifest, good.replace("versionLabel=0.2.0", "versionLabel=0.3.0"));
        check(run(command, output) == 2, "signature binds version label");
        Files.write(key, KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPublic().getEncoded());
        Files.writeString(manifest, good);
        check(run(command, output) == 2, "wrong public key");
        var malformed = new UpdateVerifier.Manifest("openveyra", 2, "0.2.0", "key-1", null, NOW.plusSeconds(60), null);
        check(!new UpdateVerifier(pair.getPublic(), Set.of()).verify(malformed, new byte[]{1}, 1, NOW).valid(), "malformed metadata fails closed");
        Files.write(key, pair.getPublic().getEncoded());
        Files.writeString(manifest, signed(pair, digest, 2, Instant.now().plusSeconds(600), "key-1"));
        check(OpenVeyraCli.run(command.toArray(String[]::new), output, output) == 0, "public CLI dispatch");
        check(OpenVeyraCli.run(new String[]{"update", "--verify", payload.toString(), "--sha256", digest, "--json"}, output, output) == 0
                && bytes.toString().contains("\"authenticated\":false"), "legacy integrity only");
        check(run(with(command, "--unknown"), output) == 2, "unknown argument");
    }

    private static int run(List<String> args, PrintStream out) {
        return OfflineUpdateCommand.run(args.toArray(String[]::new), out, out, NOW);
    }
    private static List<String> with(List<String> base, String... extra) {
        var result = new ArrayList<>(base); result.addAll(List.of(extra)); return result;
    }
    private static void check(boolean condition, String name) {
        if (!condition) throw new AssertionError("Signed update smoke failed: " + name);
    }
    private static String signed(KeyPair pair, String digest, long sequence, Instant expiry, String id) throws Exception {
        var unsigned = new UpdateVerifier.Manifest("openveyra", sequence, "0.2.0", id, digest, expiry, "");
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(pair.getPrivate());
        signer.update(unsigned.canonicalBytes());
        return "product=openveyra\nversionSequence=" + sequence + "\nversionLabel=0.2.0\nkeyId=" + id
                + "\npayloadSha256=" + digest + "\nexpiresAtEpochMs=" + expiry.toEpochMilli() + "\nsignatureBase64="
                + Base64.getEncoder().encodeToString(signer.sign()) + "\n";
    }
}
