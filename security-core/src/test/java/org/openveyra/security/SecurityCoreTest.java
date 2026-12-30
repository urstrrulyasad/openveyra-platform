package org.openveyra.security;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class SecurityCoreTest {
    @TempDir
    Path temp;

    @Test
    void auditLedgerDetectsTamperingAndTrailingTruncation() {
        AuditLedger ledger = new AuditLedger();
        ledger.append(1000L, "agent-a", "READ_TELEMETRY", "ALLOW", "ok");
        ledger.append(2000L, "agent-a", "EXEC_SHELL", "DENY", "forbidden");
        AuditLedger.Anchor anchor = ledger.anchor();
        assertTrue(ledger.verifyIntegrity());
        assertTrue(ledger.verifyAgainstAnchor(anchor));

        // Trailing truncation detected via anchor
        List<AuditLedger.Entry> truncated = List.of(ledger.snapshot().get(0));
        assertFalse(AuditLedger.verifyChain(truncated, anchor.count(), anchor.headHash()));

        List<AuditLedger.Entry> tampered = new ArrayList<>(ledger.snapshot());
        AuditLedger.Entry orig = tampered.get(1);
        tampered.set(1, new AuditLedger.Entry(
                orig.seq(), orig.timestampEpochMs(), orig.actor(), orig.action(),
                "ALLOW", orig.detail(), orig.prevHash(), orig.entryHash()));
        assertFalse(AuditLedger.verifyChain(tampered));
    }

    @Test
    void sentinelEnforcesReplayPersistenceQuarantineRevocationDelegationAndKillSwitch() {
        Path nonceFile = temp.resolve("nonces.db");
        AuditLedger audit = new AuditLedger();
        SentinelEngine sentinel = new SentinelEngine(audit, true, nonceFile);
        Instant now = Instant.parse("2026-12-30T12:00:00Z");

        SentinelEngine.ScopedToken token = new SentinelEngine.ScopedToken(
                "tok-1", "diag-agent",
                Set.of(SentinelEngine.Capability.READ_TELEMETRY, SentinelEngine.Capability.INVOKE_EXTERNAL_AI),
                now.plusSeconds(60), "nonce-1", 2);

        assertTrue(sentinel.authorize(token, SentinelEngine.Capability.READ_TELEMETRY, "jvm-1", now).allowed());
        // Replay rejected across restart!
        SentinelEngine restarted = new SentinelEngine(audit, true, nonceFile);
        assertFalse(restarted.authorize(token, SentinelEngine.Capability.READ_TELEMETRY, "jvm-1", now).allowed());

        // Delegation cannot widen capabilities, expiry, or budget
        assertThrows(SecurityException.class, () -> restarted.delegate(
                token, "child-1", "sub-agent", Set.of(SentinelEngine.Capability.RUN_JFR_CAPTURE),
                now.plusSeconds(30), "nonce-c1", 1));
        assertThrows(SecurityException.class, () -> restarted.delegate(
                token, "child-2", "sub-agent", Set.of(SentinelEngine.Capability.READ_TELEMETRY),
                now.plusSeconds(120), "nonce-c2", 1));

        // Revocation & quarantine
        SentinelEngine.ScopedToken revTok = new SentinelEngine.ScopedToken(
                "tok-rev", "worker-1", Set.of(SentinelEngine.Capability.READ_SBOM),
                now.plusSeconds(60), "nonce-r1", 5);
        restarted.revokeToken("tok-rev", "admin", "compromised");
        assertFalse(restarted.authorize(revTok, SentinelEngine.Capability.READ_SBOM, "sbom", now).allowed());

        SentinelEngine.ScopedToken qTok = new SentinelEngine.ScopedToken(
                "tok-q", "rogue-agent", Set.of(SentinelEngine.Capability.READ_SBOM),
                now.plusSeconds(60), "nonce-q1", 5);
        restarted.quarantineAgent("rogue-agent", "sec-ops", "anomaly");
        assertFalse(restarted.authorize(qTok, SentinelEngine.Capability.READ_SBOM, "sbom", now).allowed());

        // Banking mode & forbidden actions
        assertFalse(restarted.authorizeActionName(token, "EXECUTE_FINANCIAL_TX", "acct-1", now).allowed());
        assertFalse(restarted.authorizeActionName(token, "DISABLE_SENTINEL", "self", now).allowed());
        assertFalse(restarted.authorizeActionName(token, "EXEC_SHELL", "cmd", now).allowed());

        restarted.activateKillSwitch("sec-ops", "drill");
        assertTrue(restarted.isKillSwitchActive());
        assertTrue(audit.verifyIntegrity());
    }

    @Test
    void vaultSupportsScopesVersionedEnvelopeRotationAuditAndRedaction() throws Exception {
        byte[] salt = LocalVault.generateSalt();
        SecretKey key1 = LocalVault.deriveKey("strong-local-passphrase-1!".toCharArray(), salt);
        AuditLedger audit = new AuditLedger();
        LocalVault vault = new LocalVault(key1, audit);

        vault.putScoped("provider-a", "api_key", "sk-alpha-123".toCharArray());
        vault.putScoped("provider-b", "api_key", "sk-beta-456".toCharArray());
        assertEquals("sk-alpha-123", vault.getScopedInternal("provider-a", "api_key"));
        assertEquals("sk-beta-456", vault.getScopedInternal("provider-b", "api_key"));

        String sealed = vault.exportScopedSealed("provider-a", "api_key");
        assertTrue(sealed.startsWith(LocalVault.ENVELOPE_PREFIX));
        assertFalse(sealed.contains("sk-alpha-123"));
        assertEquals("header=[REDACTED]", LocalVault.redact("header=sk-alpha-123", "sk-alpha-123"));

        // Master key rotation
        SecretKey key2 = LocalVault.deriveKey("strong-local-passphrase-2!".toCharArray(), salt);
        vault.rotateMasterKey(key2);
        assertEquals("sk-alpha-123", vault.getScopedInternal("provider-a", "api_key"));

        // Old key cannot decrypt rotated envelope
        LocalVault oldVault = new LocalVault(key1);
        oldVault.importScopedSealed("provider-a", "api_key", vault.exportScopedSealed("provider-a", "api_key"));
        assertThrows(GeneralSecurityException.class, () -> oldVault.getScopedInternal("provider-a", "api_key"));
        assertFalse(audit.snapshot().isEmpty());
        assertTrue(audit.verifyIntegrity());
    }

    @Test
    void updateVerifierChecksProductEd25519HashDowngradeAndRevocation() throws Exception {
        KeyPair kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[] payload = "openveyra-release-bundle".getBytes(StandardCharsets.UTF_8);
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(payload));
        Instant now = Instant.parse("2026-12-30T12:00:00Z");
        Instant exp = now.plusSeconds(3600);

        UpdateVerifier.Manifest unsigned = new UpdateVerifier.Manifest("openveyra", 2, "0.2.0", "key-1", sha, exp, "");
        Signature sig = Signature.getInstance("Ed25519");
        sig.initSign(kp.getPrivate());
        sig.update(unsigned.canonicalBytes());
        String sigB64 = Base64.getEncoder().encodeToString(sig.sign());
        UpdateVerifier.Manifest signed = new UpdateVerifier.Manifest("openveyra", 2, "0.2.0", "key-1", sha, exp, sigB64);

        UpdateVerifier verifier = new UpdateVerifier(kp.getPublic(), Set.of());
        assertTrue(verifier.verify(signed, payload, 1, now).valid());
        assertFalse(verifier.verify(signed, payload, 2, now).valid());
        assertFalse(verifier.verify(signed, "tampered".getBytes(StandardCharsets.UTF_8), 1, now).valid());
        assertFalse(verifier.verify(signed, payload, 1, exp.plusSeconds(1)).valid());

        UpdateVerifier.Manifest wrongProd = new UpdateVerifier.Manifest("other", 2, "0.2.0", "key-1", sha, exp, sigB64);
        assertFalse(verifier.verify(wrongProd, payload, 1, now).valid());

        UpdateVerifier revoked = new UpdateVerifier(kp.getPublic(), Set.of("key-1"));
        assertFalse(revoked.verify(signed, payload, 1, now).valid());
    }
}
