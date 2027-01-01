package org.openveyra.security;

import java.nio.charset.StandardCharsets;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Locale;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Set;

/**
 * Verifies Ed25519-signed update manifests with length-prefixed canonicalization,
 * product binding, SHA-256 payload check, expiry, key revocation, and anti-rollback sequence check.
 * Fail-closed: rejects unsigned, tampered, expired, downgraded, wrong-product, or revoked bundles.
 */
public final class UpdateVerifier {
    public static final long MAX_FILE_BYTES = 8L * 1024 * 1024 * 1024;
    public static final String EXPECTED_PRODUCT = "openveyra";

    public record Manifest(
            String product,
            long versionSequence,
            String versionLabel,
            String keyId,
            String payloadSha256,
            Instant expiresAt,
            String signatureBase64
    ) {
        public byte[] canonicalBytes() {
            // Length-prefixed encoding prevents delimiter confusion attacks.
            String s = lp(product) + lp(Long.toString(versionSequence)) + lp(versionLabel)
                    + lp(keyId) + lp(payloadSha256.toLowerCase(Locale.ROOT)) + lp(Long.toString(expiresAt.toEpochMilli()));
            return s.getBytes(StandardCharsets.UTF_8);
        }

        private static String lp(String v) {
            String safe = v == null ? "" : v;
            return safe.length() + ":" + safe + ";";
        }
    }

    public record VerificationResult(boolean valid, String reason) {}

    private final PublicKey trustedKey;
    private final Set<String> revokedKeyIds;

    public UpdateVerifier(PublicKey trustedKey, Set<String> revokedKeyIds) {
        this.trustedKey = trustedKey;
        this.revokedKeyIds = Set.copyOf(revokedKeyIds);
    }

    public VerificationResult verify(Manifest manifest, byte[] payloadBytes, long installedSequence, Instant now) {
        if (payloadBytes == null) return new VerificationResult(false, "missing manifest or payload");
        VerificationResult metadata = verifyMetadata(manifest, installedSequence, now);
        if (!metadata.valid()) return metadata;
        try {
            return compareDigest(manifest, MessageDigest.getInstance("SHA-256").digest(payloadBytes));
        } catch (GeneralSecurityException e) {
            return new VerificationResult(false, "verification error");
        }
    }

    /** Verifies a file without allocating its entire contents (e.g. native installers). */
    public VerificationResult verifyFile(Manifest manifest, Path payload, long installedSequence, Instant now) {
        VerificationResult metadata = verifyMetadata(manifest, installedSequence, now);
        if (!metadata.valid()) return metadata;
        if (payload == null || !Files.isRegularFile(payload, LinkOption.NOFOLLOW_LINKS))
            return new VerificationResult(false, "missing or unsafe payload");
        try (InputStream input = Files.newInputStream(payload, LinkOption.NOFOLLOW_LINKS)) {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[64 * 1024];
            long read = 0;
            int count;
            while ((count = input.read(buffer)) != -1) {
                read += count;
                if (read > MAX_FILE_BYTES) return new VerificationResult(false, "payload byte limit exceeded");
                digest.update(buffer, 0, count);
            }
            return compareDigest(manifest, digest.digest());
        } catch (IOException | GeneralSecurityException | SecurityException e) {
            return new VerificationResult(false, "payload verification error");
        }
    }

    private VerificationResult verifyMetadata(Manifest manifest, long installedSequence, Instant now) {
        if (manifest == null || now == null || trustedKey == null || installedSequence < 0)
            return new VerificationResult(false, "missing manifest, clock or trust configuration");
        if (!EXPECTED_PRODUCT.equals(manifest.product())) {
            return new VerificationResult(false, "unexpected product identifier");
        }
        if (manifest.keyId() == null || !manifest.keyId().matches("[a-zA-Z0-9_.-]{1,64}")) {
            return new VerificationResult(false, "invalid key identifier");
        }
        if (manifest.versionLabel() == null || !manifest.versionLabel().matches("[0-9A-Za-z._+-]{1,64}")) {
            return new VerificationResult(false, "invalid version label");
        }
        if (manifest.payloadSha256() == null || !manifest.payloadSha256().matches("[a-fA-F0-9]{64}")
                || manifest.signatureBase64() == null || manifest.signatureBase64().length() > 128) {
            return new VerificationResult(false, "invalid digest or signature metadata");
        }
        if (revokedKeyIds.contains(manifest.keyId())) {
            return new VerificationResult(false, "signing key revoked");
        }
        if (manifest.expiresAt() == null || !now.isBefore(manifest.expiresAt())) {
            return new VerificationResult(false, "manifest expired");
        }
        if (manifest.versionSequence() <= installedSequence) {
            return new VerificationResult(false, "downgrade or replay rejected");
        }
        try {
            byte[] sigBytes = Base64.getDecoder().decode(manifest.signatureBase64());
            if (sigBytes.length != 64) return new VerificationResult(false, "invalid Ed25519 signature");
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(trustedKey);
            verifier.update(manifest.canonicalBytes());
            return verifier.verify(sigBytes) ? new VerificationResult(true, "signature verified")
                    : new VerificationResult(false, "invalid Ed25519 signature");
        } catch (GeneralSecurityException | IllegalArgumentException | ArithmeticException e) {
            return new VerificationResult(false, "verification error");
        }
    }

    private static VerificationResult compareDigest(Manifest manifest, byte[] actual) {
        return MessageDigest.isEqual(actual, HexFormat.of().parseHex(manifest.payloadSha256()))
                ? new VerificationResult(true, "verified")
                : new VerificationResult(false, "payload SHA-256 mismatch");
    }
}
