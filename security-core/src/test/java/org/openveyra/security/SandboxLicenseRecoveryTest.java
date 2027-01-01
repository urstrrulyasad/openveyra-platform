package org.openveyra.security;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class SandboxLicenseRecoveryTest {
    @TempDir
    Path temp;

    @Test
    void agentSandboxFailsClosedWhenIsolationUnavailable() {
        AuditLedger audit = new AuditLedger();
        AgentSandbox sandbox = new AgentSandbox(AgentSandbox.IsolationBackend.UNAVAILABLE, audit);
        assertThrows(SecurityException.class, () -> sandbox.execute(
                "untrusted-agent", List.of("echo", "hello"), temp, Duration.ofSeconds(5), 1024));
        assertTrue(audit.verifyIntegrity());
    }

    @Test
    void offlineLicenseVerifierNeverStopsJvmOrDisablesSecurityOnExpiryOrRollback() throws Exception {
        KeyPair kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        Instant issued = Instant.parse("2026-01-01T00:00:00Z");
        Instant expires = Instant.parse("2027-01-01T00:00:00Z");

        OfflineLicenseVerifier.License unsigned = new OfflineLicenseVerifier.License(
                OfflineLicenseVerifier.PRODUCT, "lic-1", "bank-a", Set.of("fleet", "ha"),
                issued, expires, "k1", "");
        Signature sig = Signature.getInstance("Ed25519");
        sig.initSign(kp.getPrivate());
        sig.update(unsigned.canonicalBytes());
        OfflineLicenseVerifier.License signed = new OfflineLicenseVerifier.License(
                OfflineLicenseVerifier.PRODUCT, "lic-1", "bank-a", Set.of("fleet", "ha"),
                issued, expires, "k1", Base64.getEncoder().encodeToString(sig.sign()));

        OfflineLicenseVerifier verifier = new OfflineLicenseVerifier(kp.getPublic(), Set.of());
        // Valid
        OfflineLicenseVerifier.LicenseStatus active = verifier.evaluate(signed, Instant.parse("2026-06-01T00:00:00Z"), null);
        assertTrue(active.enterpriseActive());
        assertTrue(active.standardJvmAllowed());
        assertTrue(active.essentialSecurityAllowed());
        assertTrue(active.auditReadAllowed());

        // Expired -> Community invariants remain TRUE
        OfflineLicenseVerifier.LicenseStatus expired = verifier.evaluate(signed, Instant.parse("2027-06-01T00:00:00Z"), null);
        assertFalse(expired.enterpriseActive());
        assertTrue(expired.standardJvmAllowed());
        assertTrue(expired.essentialSecurityAllowed());
        assertTrue(expired.auditReadAllowed());

        // Clock rollback -> pauses paid entitlements, keeps JVM & security alive
        OfflineLicenseVerifier.LicenseStatus rollback = verifier.evaluate(
                signed, Instant.parse("2026-06-01T00:00:00Z"), Instant.parse("2026-12-01T00:00:00Z"));
        assertFalse(rollback.enterpriseActive());
        assertTrue(rollback.standardJvmAllowed());
        assertTrue(rollback.essentialSecurityAllowed());
    }

    @Test
    void recoveryManagerVerifiesRestoresAndRejectsTamperedSnapshots() throws Exception {
        Path policy = temp.resolve("policy.json");
        Path db = temp.resolve("openveyra.mv.db");
        Files.writeString(policy, "{\"mode\":\"PROTECT\"}", StandardCharsets.UTF_8);
        Files.writeString(db, "synthetic-db-bytes", StandardCharsets.UTF_8);

        Path snap = temp.resolve("snap");
        RecoveryManager.createSnapshot(snap, List.of(policy, db));
        assertTrue(RecoveryManager.verifySnapshot(snap));

        Path restoreTarget = temp.resolve("restored");
        RecoveryManager.restoreSnapshot(snap, restoreTarget);
        assertEquals("{\"mode\":\"PROTECT\"}", Files.readString(restoreTarget.resolve("policy.json"), StandardCharsets.UTF_8));

        // Tamper snapshot -> restore refused
        Files.writeString(snap.resolve("policy.json"), "{\"mode\":\"DISABLED\"}", StandardCharsets.UTF_8);
        assertFalse(RecoveryManager.verifySnapshot(snap));
        assertThrows(SecurityException.class, () -> RecoveryManager.restoreSnapshot(snap, temp.resolve("bad")));

        // HMAC-authenticated snapshot rejects even attacker-recomputed SHA-256 digests!
        javax.crypto.SecretKey macKey = LocalVault.deriveKey("strong-backup-mac-key!".toCharArray(), LocalVault.generateSalt());
        Path authSnap = temp.resolve("auth-snap");
        Files.writeString(policy, "{\"mode\":\"PROTECT\"}", StandardCharsets.UTF_8);
        RecoveryManager.createAuthenticatedSnapshot(authSnap, List.of(policy), macKey);
        assertTrue(RecoveryManager.verifyAuthenticatedSnapshot(authSnap, macKey));
        Files.writeString(authSnap.resolve("policy.json"), "{\"mode\":\"DISABLED\"}", StandardCharsets.UTF_8);
        String forgedSha = RecoveryManager.sha256(authSnap.resolve("policy.json"));
        Files.writeString(authSnap.resolve("SNAPSHOT.SHA256"), forgedSha + "  policy.json\n", StandardCharsets.UTF_8);
        assertFalse(RecoveryManager.verifyAuthenticatedSnapshot(authSnap, macKey));
        assertThrows(SecurityException.class, () -> RecoveryManager.restoreAuthenticatedSnapshot(authSnap, temp.resolve("bad2"), macKey));
    }

    @Test
    void persistentAntiRollbackStoreBlocksDowngradesAndPersistsRevocations() throws Exception {
        Path state = temp.resolve("update-state.db");
        PersistentAntiRollbackStore store = PersistentAntiRollbackStore.initialize(state, 0);
        store.advanceSequence(5);
        store.revokeKey("compromised-key-1");

        PersistentAntiRollbackStore reloaded = new PersistentAntiRollbackStore(state);
        assertEquals(5, reloaded.currentSequence());
        assertTrue(reloaded.revokedKeys().contains("compromised-key-1"));
        assertThrows(SecurityException.class, () -> reloaded.advanceSequence(5));
        assertThrows(SecurityException.class, () -> reloaded.advanceSequence(3));
    }
}
