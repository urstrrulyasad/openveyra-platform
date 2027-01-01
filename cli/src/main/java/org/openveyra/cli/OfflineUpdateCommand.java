package org.openveyra.cli;

import org.openveyra.security.RecoveryManager;
import org.openveyra.security.FileVaultStore;
import org.openveyra.security.UpdateVerifier;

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
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/** Operator-controlled offline signature verification and create-only staging, never activation. */
final class OfflineUpdateCommand {
    private static final long MAX_PAYLOAD_BYTES = 8L * 1024 * 1024 * 1024;
    private static final Set<String> REQUIRED = Set.of("--manifest", "--payload", "--public-key", "--key-id", "--state");
    private static final Set<String> MANIFEST_FIELDS = Set.of("product", "versionSequence", "versionLabel", "keyId",
            "payloadSha256", "expiresAtEpochMs", "signatureBase64");

    static int run(String[] args, PrintStream out, PrintStream err, Instant now) {
        Path workspace = null;
        try {
            Map<String, String> options = new HashMap<>();
            boolean signed = false, json = false;
            for (int i = 1; i < args.length; i++) {
                String name = args[i];
                if (name.equals("--verify-signed") && !signed) { signed = true; continue; }
                if (name.equals("--json") && !json) { json = true; continue; }
                if ((!REQUIRED.contains(name) && !name.equals("--stage")) || i + 1 >= args.length
                        || args[i + 1].startsWith("--") || options.putIfAbsent(name, args[++i]) != null)
                    throw new IllegalArgumentException("Invalid update arguments");
            }
            if (!signed || !options.keySet().containsAll(REQUIRED)) throw new IllegalArgumentException("Missing signed update arguments");

            byte[] manifestRaw = readBounded(Path.of(options.get("--manifest")), 8192);
            var manifest = manifest(manifestRaw);
            String expectedKeyId = options.get("--key-id");
            if (!expectedKeyId.matches("[A-Za-z0-9_.-]{1,64}") || !expectedKeyId.equals(manifest.keyId()))
                throw new SecurityException("Signing key identity mismatch");

            // Trust material is supplied separately by an authorized operator, not from the bundle.
            PublicKey key = key(readBounded(Path.of(options.get("--public-key")), 4096));
            State state = state(readBounded(Path.of(options.get("--state")), 65536));
            Path payload = Path.of(options.get("--payload")).toAbsolutePath().normalize();
            if (!Files.isRegularFile(payload, LinkOption.NOFOLLOW_LINKS)
                    || Files.size(payload) > MAX_PAYLOAD_BYTES) throw new SecurityException("Unsafe payload");
            var verifier = new UpdateVerifier(key, state.revoked());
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
                result = verifier.verifyFile(manifest, copy, state.sequence(), now);
                if (!result.valid()) throw new SecurityException("Update verification failed");
                Path stagedManifest = workspace.resolve("manifest.txt");
                Files.write(stagedManifest, manifestRaw, StandardOpenOption.CREATE_NEW);
                FileVaultStore.restrictOwnerOnly(stagedManifest);
                RecoveryManager.publishNewDirectory(workspace, target);
                workspace = null;
            } else {
                result = verifier.verifyFile(manifest, payload, state.sequence(), now);
                if (!result.valid()) throw new SecurityException("Update verification failed");
            }
            if (json) out.printf("{\"verified\":true,\"authenticated\":true,\"staged\":%s,\"activated\":false,\"stateChanged\":false}%n", staged);
            else out.println(staged ? "Signed update verified and staged; not activated." : "Signed update verified; no files or state changed.");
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

    private static byte[] readBounded(Path path, int maximum) throws Exception {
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

    private static UpdateVerifier.Manifest manifest(byte[] raw) {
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

    private record State(long sequence, Set<String> revoked) {}
    private static State state(byte[] raw) {
        Long sequence = null;
        Set<String> revoked = new HashSet<>();
        for (String line : lines(raw)) {
            if (line.startsWith("seq=") && sequence == null) sequence = number(line.substring(4));
            else if (line.startsWith("revoked=") && line.substring(8).matches("[A-Za-z0-9_.-]{1,64}")
                    && revoked.add(line.substring(8))) { /* exact recognized revocation */ }
            else throw new IllegalArgumentException("Invalid anti-rollback state");
        }
        if (sequence == null) throw new IllegalArgumentException("No anti-rollback floor");
        return new State(sequence, Set.copyOf(revoked));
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

    private static PublicKey key(byte[] raw) throws Exception {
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
