package org.openveyra.security;

import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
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
    @Test
    void auditLedgerDetectsTampering() {
        AuditLedger ledger = new AuditLedger();
        ledger.append(1000L, "agent-a", "READ_TELEMETRY", "ALLOW", "ok");
        ledger.append(2000L, "agent-a", "EXEC_SHELL", "DENY", "forbidden");
        assertTrue(ledger.verifyIntegrity());

        List<AuditLedger.Entry> tampered = new ArrayList<>(ledger.snapshot());
        AuditLedger.Entry orig = tampered.get(1);
        tampered.set(1, new AuditLedger.Entry(
                orig.seq(), orig.timestampEpochMs(), orig.actor(), orig.action(),
                "ALLOW", orig.detail(), orig.prevHash(), orig.entryHash()));
        assertFalse(AuditLedger.verifyChain(tampered));
    }

    @Test
    void sentinelEnforcesDefaultDenyReplayBankingKillSwitchAndForbiddenActions() {
        AuditLedger audit = new AuditLedger();
        SentinelEngine sentinel = new SentinelEngine(audit, true);
        Instant now = Instant.parse("2026-12-30T12:00:00Z");

        SentinelEngine.ScopedToken token = new SentinelEngine.ScopedToken(
                "tok-1", "diag-agent",
                Set.of(SentinelEngine.Capability.READ_TELEMETRY, SentinelEngine.Capability.INVOKE_EXTERNAL_AI),
                now.plusSeconds(60), "nonce-1", 1);

        assertTrue(sentinel.authorize(token, SentinelEngine.Capability.READ_TELEMETRY, "jvm-1", now).allowed());
        // Replay rejected
        assertFalse(sentinel.authorize(token, SentinelEngine.Capability.READ_TELEMETRY, "jvm-1", now).allowed());

        // Banking Mode blocks external AI even when token carries capability
        SentinelEngine.ScopedToken tok2 = new SentinelEngine.ScopedToken(
                "tok-2", "diag-agent", Set.of(SentinelEngine.Capability.INVOKE_EXTERNAL_AI),
                now.plusSeconds(60), "nonce-2", 5);
        assertFalse(sentinel.authorize(tok2, SentinelEngine.Capability.INVOKE_EXTERNAL_AI, "ext", now).allowed());

        // Forbidden actions always blocked
        SentinelEngine.ScopedToken tok3 = new SentinelEngine.ScopedToken(
                "tok-3", "malicious-agent", Set.of(SentinelEngine.Capability.READ_TELEMETRY),
                now.plusSeconds(60), "nonce-3", 5);
        assertFalse(sentinel.authorizeActionName(tok3, "EXECUTE_FINANCIAL_TX", "acct-1", now).allowed());
        assertFalse(sentinel.authorizeActionName(tok3, "DISABLE_SENTINEL", "self", now).allowed());
        assertFalse(sentinel.authorizeActionName(tok3, "EXEC_SHELL", "cmd", now).allowed());

        // Kill switch blocks everything
        sentinel.activateKillSwitch("sec-ops", "incident drill");
        SentinelEngine.ScopedToken tok4 = new SentinelEngine.ScopedToken(
                "tok-4", "diag-agent", Set.of(SentinelEngine.Capability.READ_TELEMETRY),
                now.plusSeconds(60), "nonce-4", 5);
        assertFalse(sentinel.authorize(tok4, SentinelEngine.Capability.READ_TELEMETRY, "jvm-1", now).allowed());
        assertTrue(audit.verifyIntegrity());
    }

    @Test
    void vaultEncryptsDetectsTamperAndRedacts() throws Exception {
        byte[] salt = LocalVault.generateSalt();
        SecretKey key = LocalVault.deriveKey("strong-local-passphrase!".toCharArray(), salt);
        LocalVault vault = new LocalVault(key);
        vault.put("openai_key", "sk-synthetic-secret-123".toCharArray());

        assertEquals("sk-synthetic-secret-123", vault.getInternal("openai_key"));
        String sealed = vault.exportSealed("openai_key");
        assertFalse(sealed.contains("sk-synthetic-secret-123"));
        assertEquals("header=[REDACTED]", LocalVault.redact("header=sk-synthetic-secret-123", "sk-synthetic-secret-123"));

        // Wrong key fails closed
        SecretKey wrongKey = LocalVault.deriveKey("another-wrong-passphrase!".toCharArray(), salt);
        LocalVault otherVault = new LocalVault(wrongKey);
        otherVault.importSealed("openai_key", sealed);
        assertThrows(GeneralSecurityException.class, () -> otherVault.getInternal("openai_key"));
    }

    @Test
    void updateVerifierChecksEd25519HashDowngradeAndRevocation() throws Exception {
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
        assertFalse(verifier.verify(signed, payload, 2, now).valid()); // downgrade/replay
        assertFalse(verifier.verify(signed, "tampered".getBytes(StandardCharsets.UTF_8), 1, now).valid());
        assertFalse(verifier.verify(signed, payload, 1, exp.plusSeconds(1)).valid());

        UpdateVerifier revoked = new UpdateVerifier(kp.getPublic(), Set.of("key-1"));
        assertFalse(revoked.verify(signed, payload, 1, now).valid());
    }
}
