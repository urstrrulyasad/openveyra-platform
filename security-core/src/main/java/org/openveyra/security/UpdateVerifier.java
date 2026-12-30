package org.openveyra.security;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Set;

/**
 * Verifies Ed25519-signed update manifests with SHA-256 payload check,
 * expiry check, key revocation list, and monotonic downgrade protection.
 * Fail-closed: rejects unsigned, tampered, expired, downgraded, or revoked bundles.
 */
public final class UpdateVerifier {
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
            String s = product + "|" + versionSequence + "|" + versionLabel + "|"
                    + keyId + "|" + payloadSha256.toLowerCase() + "|" + expiresAt.toEpochMilli();
            return s.getBytes(StandardCharsets.UTF_8);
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
        if (manifest == null || payloadBytes == null) {
            return new VerificationResult(false, "missing manifest or payload");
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
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(trustedKey);
            verifier.update(manifest.canonicalBytes());
            if (!verifier.verify(sigBytes)) {
                return new VerificationResult(false, "invalid Ed25519 signature");
            }
            String actualHash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(payloadBytes));
            if (!MessageDigest.isEqual(
                    actualHash.getBytes(StandardCharsets.UTF_8),
                    manifest.payloadSha256().toLowerCase().getBytes(StandardCharsets.UTF_8))) {
                return new VerificationResult(false, "payload SHA-256 mismatch");
            }
            return new VerificationResult(true, "verified");
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return new VerificationResult(false, "verification error: " + e.getClass().getSimpleName());
        }
    }
}
