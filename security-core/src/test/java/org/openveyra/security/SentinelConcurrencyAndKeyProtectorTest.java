package org.openveyra.security;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class SentinelConcurrencyAndKeyProtectorTest {
    @Test
    void concurrentReplayAllowsExactlyOneWinnerPerNonce() throws Exception {
        AuditLedger audit = new AuditLedger();
        SentinelEngine sentinel = new SentinelEngine(audit, true);
        Instant now = Instant.parse("2026-12-30T12:00:00Z");
        SentinelEngine.ScopedToken shared = new SentinelEngine.ScopedToken(
                "tok-race", "agent-race", Set.of(SentinelEngine.Capability.READ_TELEMETRY),
                now.plusSeconds(60), "single-use-nonce", 10);

        int threads = 16;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch go = new CountDownLatch(1);
        AtomicInteger allowed = new AtomicInteger();

        for (int i = 0; i < threads; i++) {
            pool.submit(() -> {
                ready.countDown();
                try {
                    go.await();
                    if (sentinel.authorize(shared, SentinelEngine.Capability.READ_TELEMETRY, "jvm-1", now).allowed()) {
                        allowed.incrementAndGet();
                    }
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            });
        }
        ready.await();
        go.countDown();
        pool.shutdown();
        while (!pool.isTerminated()) Thread.sleep(10);

        assertEquals(1, allowed.get(), "Exactly one thread must succeed for a single-use nonce");
        assertTrue(audit.verifyIntegrity());
    }

    @Test
    void keyProtectorContractsFailClosedWithoutNativeBinding() throws Exception {
        KeyProtector.PassphraseKeyProtector pbkdf2 = new KeyProtector.PassphraseKeyProtector(
                "strong-passphrase-123!".toCharArray(), LocalVault.generateSalt());
        assertTrue(pbkdf2.isAvailable());
        assertEquals(32, pbkdf2.unlock().getEncoded().length);

        // Windows DPAPI is now genuinely implemented on Windows and fails closed when the key blob is absent.
        KeyProtector.WindowsDpapiKeyProtector dpapi = new KeyProtector.WindowsDpapiKeyProtector(
                java.nio.file.Path.of("nonexistent-dpapi-dir", "missing.dpapi"));
        assertThrows(java.security.GeneralSecurityException.class, dpapi::unlock);

        // Linux Secret Service remains fail-closed until libsecret/dbus binding is configured.
        KeyProtector.LinuxSecretServiceKeyProtector secretService = new KeyProtector.LinuxSecretServiceKeyProtector(false);
        assertFalse(secretService.isAvailable());
        assertThrows(java.security.GeneralSecurityException.class, secretService::unlock);
    }
}
