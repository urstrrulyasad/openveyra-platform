package org.openveyra.cli;

import org.openveyra.security.RecoveryManager;
import org.openveyra.security.FileVaultStore;
import org.openveyra.security.UpdateVerifier;
import org.openveyra.security.PersistentAntiRollbackStore;

import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.time.Clock;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

/** Operator-controlled offline signature verification and create-only staging, never activation. */
final class OfflineUpdateCommand {
    private static final long MAX_PAYLOAD_BYTES = UpdateVerifier.MAX_FILE_BYTES;
    private static final Set<String> REQUIRED = Set.of("--manifest", "--payload", "--public-key", "--key-id", "--state");
    private static final Set<String> MANIFEST_FIELDS = Set.of("product", "versionSequence", "versionLabel", "keyId",
            "payloadSha256", "expiresAtEpochMs", "signatureBase64");

    static int verifyPair(String[] args, PrintStream out, PrintStream err, Clock clock) {
        boolean json = args.length == 8 && "--json".equals(args[7]);
        try {
            if (args.length != 7 && !json) throw new IllegalArgumentException();
            for (int i = 2; i <= 6; i++)
                if (args[i].isBlank() || args[i].startsWith("--")) throw new IllegalArgumentException();
            if (!args[5].matches("[A-Za-z0-9_.-]{1,64}")) throw new IllegalArgumentException();
            var candidate = stagedPairMember(Path.of(args[2]), args[5]);
            var previous = stagedPairMember(Path.of(args[3]), args[5]);
            var key = key(readBounded(Path.of(args[4]), 4096));
            var store = new PersistentAntiRollbackStore(Path.of(args[6]));
            store.verifySignedPair(candidate, previous, key, clock);
            if (json) out.printf(java.util.Locale.ROOT,
                    "{\"pairVerified\":true,\"installedSequence\":%d,\"candidateSequence\":%d,"
                    + "\"packageManagerChecked\":false,\"activated\":false,\"stateChanged\":false}%n",
                    previous.manifest().versionSequence(), candidate.manifest().versionSequence());
            else out.println("Both signatures and sequences verified. Native compatibility not checked. Nothing installed.");
            return 0;
        } catch (Exception refused) {
            if (json) out.println("{\"pairVerified\":false,\"activated\":false,\"stateChanged\":false}");
            else err.println("Pair refused. Check protected state, pending recovery, signed files and trusted key.");
            return 2;
        }
    }

    private static PersistentAntiRollbackStore.SignedPackage stagedPairMember(Path directory, String keyId)
            throws Exception {
        if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) throw new SecurityException();
        var signed = manifest(readBounded(directory.resolve("manifest.txt"), 8192));
        if (!keyId.equals(signed.keyId())) throw new SecurityException();
        return new PersistentAntiRollbackStore.SignedPackage(signed, directory.resolve("payload.bin"));
    }

    static int run(String[] args, PrintStream out, PrintStream err, Instant now) {
        return run(args, out, err, Clock.fixed(now, ZoneOffset.UTC));
    }

    static int run(String[] args, PrintStream out, PrintStream err, Clock clock) {
        Path workspace = null;
        try {
            Map<String, String> options = new HashMap<>();
            boolean signed = false, json = false, snapshotOnly = false;
            for (int i = 1; i < args.length; i++) {
                String name = args[i];
                if (name.equals("--verify-signed") && !signed) { signed = true; continue; }
                if (name.equals("--json") && !json) { json = true; continue; }
                if (name.equals("--snapshot-only") && !snapshotOnly) { snapshotOnly = true; continue; }
                if ((!REQUIRED.contains(name) && !name.equals("--stage")) || i + 1 >= args.length
                        || args[i + 1].startsWith("--") || options.putIfAbsent(name, args[++i]) != null)
                    throw new IllegalArgumentException("Invalid update arguments");
            }
            if (!signed || !options.keySet().containsAll(REQUIRED)) throw new IllegalArgumentException("Missing signed update arguments");
            if (snapshotOnly && options.containsKey("--stage"))
                throw new IllegalArgumentException("A snapshot-only verification cannot publish a stage");

            byte[] manifestRaw = readBounded(Path.of(options.get("--manifest")), 8192);
            var manifest = manifest(manifestRaw);
            String expectedKeyId = options.get("--key-id");
            if (!expectedKeyId.matches("[A-Za-z0-9_.-]{1,64}") || !expectedKeyId.equals(manifest.keyId()))
                throw new SecurityException("Signing key identity mismatch");

            // Trust material is supplied separately by an authorized operator, not from the bundle.
            PublicKey key = key(readBounded(Path.of(options.get("--public-key")), 4096));
            Path statePath = Path.of(options.get("--state"));
            var store = snapshotOnly ? null : new PersistentAntiRollbackStore(statePath);
            Path payload = Path.of(options.get("--payload")).toAbsolutePath().normalize();
            if (!Files.isRegularFile(payload, LinkOption.NOFOLLOW_LINKS)
                    || Files.size(payload) > MAX_PAYLOAD_BYTES) throw new SecurityException("Unsafe payload");
            UpdateVerifier.VerificationResult result;
            boolean staged = options.containsKey("--stage");
            if (staged) {
                Path target = Path.of(options.get("--stage")).toAbsolutePath().normalize();
                if (target.getParent() == null || Files.exists(target, LinkOption.NOFOLLOW_LINKS))
                    throw new SecurityException("Destination already exists or invalid");
                workspace = RecoveryManager.createPrivateWorkspace(target.getParent());
                Path copy = workspace.resolve("payload.bin");
                // Verify the exact staged copy, never activate or extract an archive.
                copyBounded(payload, copy);
                FileVaultStore.restrictOwnerOnly(copy);
                Path stagedManifest = workspace.resolve("manifest.txt");
                Files.write(stagedManifest, manifestRaw, StandardOpenOption.CREATE_NEW);
                FileVaultStore.restrictOwnerOnly(stagedManifest);
                result = store.publishSignedStage(manifest, key, workspace, target, clock);
                if (!result.valid()) throw new SecurityException("Update verification failed");
                workspace = null;
            } else {
                if (snapshotOnly) {
                    var state = PersistentAntiRollbackStore.readSnapshot(statePath);
                    result = new UpdateVerifier(key, state.revokedKeys()).verifyFile(manifest, payload, state.sequence(), clock.instant());
                    if (result.valid() && !clock.instant().isBefore(manifest.expiresAt()))
                        throw new SecurityException("Manifest expired during verification");
                } else {
                    result = store.verifySignedPayload(manifest, key, payload, clock);
                }
                if (!result.valid()) throw new SecurityException("Update verification failed");
            }
            if (json) out.printf("{\"verified\":true,\"authenticated\":true,\"staged\":%s,\"activated\":false,\"stateChanged\":false,\"protectedState\":%s}%n", staged, !snapshotOnly);
            else out.println(staged ? "Signed update verified and staged; not activated." : snapshotOnly ? "Signed update verified against a read-only snapshot; no files or state changed." : "Signed update verified against protected state; no files or state changed.");
            return 0;
        } catch (Exception e) {
            err.println("Signed update refused. Check arguments, protected trust material, signature, sequence, expiry and payload integrity.");
            return 2;
        } finally {
            if (workspace != null) {
                try (var walk = Files.walk(workspace)) {
                    for (Path p : walk.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
                } catch (Exception e) {
                    err.println("Private staging cleanup incomplete; inspect the local staging directory before retrying.");
                }
            }
        }
    }

    static byte[] readBounded(Path path, int maximum) throws java.io.IOException {
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) || Files.size(path) > maximum)
            throw new SecurityException("Unsafe trust metadata");
        try (InputStream in = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            byte[] raw = in.readNBytes(maximum + 1);
            if (raw.length > maximum) throw new SecurityException("Metadata too large");
            return raw;
        }
    }

    private static void copyBounded(Path source, Path destination) throws Exception {
        try (InputStream in = Files.newInputStream(source, LinkOption.NOFOLLOW_LINKS);
             OutputStream out = Files.newOutputStream(destination, StandardOpenOption.CREATE_NEW)) {
            byte[] buffer = new byte[64 * 1024];
            long bytes = 0;
            int n;
            while ((n = in.read(buffer)) != -1) {
                bytes += n;
                if (bytes > MAX_PAYLOAD_BYTES) throw new SecurityException("Payload too large");
                out.write(buffer, 0, n);
            }
        }
    }

    static UpdateVerifier.Manifest manifest(byte[] raw) {
        Map<String, String> fields = new HashMap<>();
        for (String line : lines(raw)) {
            int split = line.indexOf('=');
            if (split <= 0 || !MANIFEST_FIELDS.contains(line.substring(0, split))
                    || fields.putIfAbsent(line.substring(0, split), line.substring(split + 1)) != null)
                throw new IllegalArgumentException("Invalid manifest fields");
        }
        if (!fields.keySet().equals(MANIFEST_FIELDS)) throw new IllegalArgumentException("Incomplete manifest");
        return new UpdateVerifier.Manifest(fields.get("product"), number(fields.get("versionSequence")),
                fields.get("versionLabel"), fields.get("keyId"), fields.get("payloadSha256"),
                Instant.ofEpochMilli(number(fields.get("expiresAtEpochMs"))), fields.get("signatureBase64"));
    }

    private static String[] lines(byte[] raw) {
        for (byte b : raw) if (b < 0 || (b < 32 && b != '\n' && b != '\r') || b == 127)
            throw new IllegalArgumentException("Metadata must be ASCII");
        return new String(raw, StandardCharsets.US_ASCII).split("\\r?\\n");
    }

    private static long number(String value) {
        if (!value.matches("0|[1-9][0-9]{0,18}")) throw new IllegalArgumentException("Invalid sequence or expiry");
        return Long.parseLong(value);
    }

    static PublicKey key(byte[] raw) throws Exception {
        String pem = new String(raw, StandardCharsets.US_ASCII);
        if (pem.startsWith("-----BEGIN PUBLIC KEY-----")) {
            String normalized = pem.replace("\r\n", "\n").stripTrailing();
            String prefix = "-----BEGIN PUBLIC KEY-----\n", suffix = "\n-----END PUBLIC KEY-----";
            if (!normalized.startsWith(prefix) || !normalized.endsWith(suffix)) throw new IllegalArgumentException("Invalid PEM");
            raw = Base64.getDecoder().decode(normalized.substring(prefix.length(), normalized.length() - suffix.length()).replace("\n", ""));
        }
        return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(raw));
    }
}
