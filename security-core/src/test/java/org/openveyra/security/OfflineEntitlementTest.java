package org.openveyra.security;

import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class OfflineEntitlementTest {
    private static final Instant ISSUED = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant EXPIRY = Instant.parse("2027-01-01T00:00:00Z");

    private static OfflineLicenseVerifier.License license(Set<String> entitlements, Instant issued, Instant expiry, String signature) {
        return new OfflineLicenseVerifier.License(OfflineLicenseVerifier.PRODUCT, "lic-1", "bank-a",
                entitlements, issued, expiry, "key-1", signature);
    }

    private static OfflineLicenseVerifier.License sign(KeyPair pair, Set<String> entitlements, Instant issued, Instant expiry) throws Exception {
        var unsigned = license(entitlements, issued, expiry, "");
        Signature sig = Signature.getInstance("Ed25519");
        sig.initSign(pair.getPrivate());
        sig.update(unsigned.canonicalBytes());
        return license(entitlements, issued, expiry, Base64.getEncoder().encodeToString(sig.sign()));
    }

    private static void assertCommunity(OfflineLicenseVerifier.LicenseStatus result) {
        assertFalse(result.enterpriseActive());
        assertTrue(result.standardJvmAllowed());
        assertTrue(result.essentialSecurityAllowed());
        assertTrue(result.auditReadAllowed());
    }

    @Test void exactEntitlementsAreImmutableAndCannotUseDelimiterAliases() throws Exception {
        var pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var verifier = new OfflineLicenseVerifier(pair.getPublic(), Set.of());
        Set<String> mutable = new HashSet<>(Set.of("fleet", "ha"));
        var valid = sign(pair, mutable, ISSUED, EXPIRY);
        mutable.add("governance");
        assertTrue(verifier.allowsEntitlement(valid, "fleet", ISSUED, null));
        assertFalse(verifier.allowsEntitlement(valid, "governance", ISSUED, null));
        assertThrows(UnsupportedOperationException.class, () -> valid.entitlements().add("governance"));
        // Previous comma-joined canonicalization could equate sets with a
        // comma inside one entitlement; the verifier now rejects such fields.
        var alias = license(Set.of("fleet,ha"), ISSUED, EXPIRY, valid.signatureBase64());
        assertCommunity(verifier.evaluate(alias, ISSUED, null));
        var tampered = license(Set.of("fleet", "ha", "governance"), ISSUED, EXPIRY, valid.signatureBase64());
        assertCommunity(verifier.evaluate(tampered, ISSUED, null));
    }

    @Test void timeWindowSignatureAndMissingKeyFailClosedForPaidFeaturesOnly() throws Exception {
        var pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var valid = sign(pair, Set.of("fleet"), ISSUED, EXPIRY);
        var verifier = new OfflineLicenseVerifier(pair.getPublic(), Set.of());
        assertCommunity(verifier.evaluate(valid, ISSUED.minusSeconds(1), null));
        assertCommunity(verifier.evaluate(valid, EXPIRY, null));
        assertCommunity(verifier.evaluate(valid, ISSUED, EXPIRY));
        assertCommunity(verifier.evaluate(valid, null, null));
        assertCommunity(new OfflineLicenseVerifier(null, Set.of()).evaluate(valid, ISSUED, null));
        assertCommunity(new OfflineLicenseVerifier(pair.getPublic(), Set.of("key-1")).evaluate(valid, ISSUED, null));
        var finerPrecision = license(Set.of("fleet"), ISSUED, EXPIRY.plusNanos(1), valid.signatureBase64());
        assertCommunity(verifier.evaluate(finerPrecision, ISSUED, null));
        var malformed = license(Set.of("fleet"), ISSUED, EXPIRY, "not-base64");
        assertCommunity(verifier.evaluate(malformed, ISSUED, null));
    }
}
