package org.openveyra.security;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;
import java.util.Set;

/**
 * Ed25519 signed offline Enterprise entitlement verifier with clock-rollback detection.
 * Non-negotiable invariant: license expiry or tampering NEVER interrupts standard Java execution,
 * NEVER disables essential security controls, and NEVER deletes audit records.
 */
public final class OfflineLicenseVerifier {
    public static final String PRODUCT = "openveyra-enterprise";

    public record License(
            String product,
            String licenseId,
            String customerId,
            Set<String> entitlements,
            Instant issuedAt,
            Instant expiresAt,
            String keyId,
            String signatureBase64
    ) {
        public byte[] canonicalBytes() {
            String sortedEnts = entitlements.stream().sorted().reduce((a, b) -> a + "," + b).orElse("");
            return (lp(product) + lp(licenseId) + lp(customerId) + lp(sortedEnts)
                    + lp(Long.toString(issuedAt.toEpochMilli()))
                    + lp(Long.toString(expiresAt.toEpochMilli()))
                    + lp(keyId)).getBytes(StandardCharsets.UTF_8);
        }

        private static String lp(String s) {
            String v = s == null ? "" : s;
            return v.length() + ":" + v + ";";
        }
    }

    public record LicenseStatus(
            boolean enterpriseActive,
            boolean standardJvmAllowed,
            boolean essentialSecurityAllowed,
            boolean auditReadAllowed,
            String reason
    ) {}

    private final PublicKey trustedKey;
    private final Set<String> revokedKeyIds;

    public OfflineLicenseVerifier(PublicKey trustedKey, Set<String> revokedKeyIds) {
        this.trustedKey = trustedKey;
        this.revokedKeyIds = Set.copyOf(revokedKeyIds);
    }

    public LicenseStatus evaluate(License license, Instant now, Instant lastObservedWallClock) {
        if (license == null) {
            return communityOnly("no enterprise license installed (Community Edition active)");
        }
        if (lastObservedWallClock != null && now.isBefore(lastObservedWallClock.minusSeconds(300))) {
            return communityOnly("clock rollback detected; new paid entitlements paused");
        }
        if (!PRODUCT.equals(license.product())) {
            return communityOnly("invalid product in license");
        }
        if (revokedKeyIds.contains(license.keyId())) {
            return communityOnly("license signing key revoked");
        }
        try {
            byte[] sig = Base64.getDecoder().decode(license.signatureBase64());
            Signature v = Signature.getInstance("Ed25519");
            v.initVerify(trustedKey);
            v.update(license.canonicalBytes());
            if (!v.verify(sig)) {
                return communityOnly("invalid license signature");
            }
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return communityOnly("license verification error");
        }
        if (!now.isBefore(license.expiresAt())) {
            return communityOnly("license expired; JVMs, essential security, and audit remain active");
        }
        return new LicenseStatus(true, true, true, true, "enterprise license valid");
    }

    private static LicenseStatus communityOnly(String reason) {
        // Community invariants are ALWAYS true regardless of license state.
        return new LicenseStatus(false, true, true, true, reason);
    }
}
