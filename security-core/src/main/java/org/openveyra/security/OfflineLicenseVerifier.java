package org.openveyra.security;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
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
        public License {
            // Never retain a caller-owned mutable entitlement collection.
            entitlements = entitlements == null ? Set.of() : Set.copyOf(entitlements);
        }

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

    private static boolean identifier(String value) {
        return value != null && value.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");
    }

    private static boolean entitlement(String value) {
        return value != null && value.matches("[a-z][a-z0-9._-]{0,63}");
    }

    private static boolean wellFormed(License license) {
        return PRODUCT.equals(license.product())
                && identifier(license.licenseId()) && identifier(license.customerId()) && identifier(license.keyId())
                && !license.entitlements().isEmpty() && license.entitlements().size() <= 64
                && license.entitlements().stream().allMatch(OfflineLicenseVerifier::entitlement)
                && license.issuedAt() != null && license.expiresAt() != null
                // The original signed format represents time in milliseconds.
                // Reject finer precision instead of allowing unsigned sub-ms changes.
                && license.issuedAt().getNano() % 1_000_000 == 0
                && license.expiresAt().getNano() % 1_000_000 == 0
                && license.issuedAt().isBefore(license.expiresAt())
                && license.signatureBase64() != null && license.signatureBase64().length() == 88;
    }

    /** Authorize only the exact signed entitlement, never just the edition flag. */
    public boolean allowsEntitlement(License license, String feature, Instant now, Instant lastObservedWallClock) {
        return entitlement(feature)
                && evaluate(license, now, lastObservedWallClock).enterpriseActive()
                && license.entitlements().contains(feature);
    }

    public LicenseStatus evaluate(License license, Instant now, Instant lastObservedWallClock) {
        if (license == null) {
            return communityOnly("no enterprise license installed (Community Edition active)");
        }
        if (now == null || trustedKey == null || !wellFormed(license)) {
            return communityOnly("license verification configuration or fields invalid");
        }
        try {
            if (lastObservedWallClock != null && now.isBefore(lastObservedWallClock.minusSeconds(300))) {
                return communityOnly("clock rollback detected; new paid entitlements paused");
            }
            if (revokedKeyIds.contains(license.keyId())) {
                return communityOnly("license signing key revoked");
            }
            byte[] sig = Base64.getDecoder().decode(license.signatureBase64());
            if (sig.length != 64 || !Base64.getEncoder().encodeToString(sig).equals(license.signatureBase64())) {
                return communityOnly("invalid license signature encoding");
            }
            Signature v = Signature.getInstance("Ed25519");
            v.initVerify(trustedKey);
            v.update(license.canonicalBytes());
            if (!v.verify(sig)) {
                return communityOnly("invalid license signature");
            }
            if (now.isBefore(license.issuedAt())) {
                return communityOnly("license not yet valid");
            }
            if (!now.isBefore(license.expiresAt())) {
                return communityOnly("license expired; JVMs, essential security, and audit remain active");
            }
        } catch (GeneralSecurityException | RuntimeException e) {
            return communityOnly("license verification error");
        }
        return new LicenseStatus(true, true, true, true, "enterprise license valid");
    }

    private static LicenseStatus communityOnly(String reason) {
        // Community invariants are ALWAYS true regardless of license state.
        return new LicenseStatus(false, true, true, true, reason);
    }
}

