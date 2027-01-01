package org.openveyra.security;

import org.junit.jupiter.api.Test;
import java.time.Instant;
import java.util.Set;
import static org.junit.jupiter.api.Assertions.*;

class IsolatedHeapDiagnosticTest {
    private final AuditLedger ledger = new AuditLedger();
    private final SentinelEngine gate = new SentinelEngine(ledger, true);
    private final IsolatedHeapDiagnostic diagnostic = new IsolatedHeapDiagnostic(gate, ledger);
    private final SentinelEngine.ScopedToken token = new SentinelEngine.ScopedToken("once", "local-heap",
            Set.of(SentinelEngine.Capability.READ_TELEMETRY), Instant.now().plusSeconds(60), "one", 1);

    @Test void rejectsUnboundedOrInconsistentSamplesBeforeSpendingToken() {
        for (long[] sample : new long[][]{{-1,1},{1,0},{2,1},{0,9_007_199_254_740_992L}}) {
            assertThrows(IllegalArgumentException.class, () -> diagnostic.analyze(token,sample[0],sample[1]));
        }
        assertTrue(ledger.snapshot().isEmpty());
    }

    @Test void authorizationRequiredEvenOnHostsWithoutBackend() {
        var other = new SentinelEngine.ScopedToken("other", "local-heap",
                Set.of(SentinelEngine.Capability.READ_SBOM), Instant.now().plusSeconds(60), "two", 1);
        assertThrows(SecurityException.class, () -> diagnostic.analyze(other, 13, 100));
        gate.activateKillSwitch("local", "test");
        assertThrows(SecurityException.class, () -> diagnostic.analyze(token, 13, 100));
        assertTrue(ledger.snapshot().stream().noneMatch(entry -> entry.decision().equals("ALLOW")));
        assertTrue(ledger.verifyIntegrity());
    }

    @Test void unavailableBoundaryNeverFallsBackOrRefundsAnAttempt() {
        String before = System.getProperty("openveyra.home");
        try {
            System.clearProperty("openveyra.home");
            assertThrows(SecurityException.class, () -> diagnostic.analyze(token, 1, 2));
            assertThrows(SecurityException.class, () -> diagnostic.analyze(token, 1, 2));
            var events = ledger.snapshot();
            assertEquals(3,events.size());
            assertEquals("ALLOW",events.get(0).decision());
            assertEquals("DENY",events.get(1).decision());
            assertEquals("replay detected",events.get(2).detail());
        } finally {
            if (before != null) System.setProperty("openveyra.home", before);
        }
    }

    @Test void checkNumericProtocolAndBoundaryThresholds() {
        for (int n : new int[]{0,74,75,89,90,100}) {
            var output = new AgentSandbox.SandboxResult(0, (n+1)+"\n",false,false);
            var report = IsolatedHeapDiagnostic.validate(IsolatedHeapDiagnostic.decode(output), n,100);
            assertEquals(n, report.percent());
            assertEquals(n < 75 ? "NORMAL" : n < 90 ? "ELEVATED" : "HIGH", report.pressure().name());
        }
        assertThrows(SecurityException.class, () -> IsolatedHeapDiagnostic.validate(15, 9, 10));
        for (var result : new AgentSandbox.SandboxResult[]{
                new AgentSandbox.SandboxResult(0,"91\n",true,false),
                new AgentSandbox.SandboxResult(0,"91\n",false,true),
                new AgentSandbox.SandboxResult(126,"91\n",false,false),
                new AgentSandbox.SandboxResult(0,"91\nextra",false,false),
                new AgentSandbox.SandboxResult(0,"102\n",false,false)}) {
            assertThrows(SecurityException.class, () -> IsolatedHeapDiagnostic.decode(result));
        }
    }
}
