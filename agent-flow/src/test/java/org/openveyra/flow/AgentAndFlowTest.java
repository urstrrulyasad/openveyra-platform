package org.openveyra.flow;

import org.junit.jupiter.api.Test;
import org.openveyra.agents.AgentCatalog;
import org.openveyra.security.AuditLedger;
import org.openveyra.security.SentinelEngine;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class AgentAndFlowTest {
    @Test
    void catalogIncludesAll9CommunityBuiltInsAndUnlimitedCustomAgents() {
        AgentCatalog catalog = new AgentCatalog();
        assertEquals(9, catalog.list().size());
        for (int i = 0; i < 20; i++) {
            catalog.registerCustom(new AgentCatalog.AgentDefinition(
                    "custom-" + i, "Custom " + i, "1.0.0", "Community",
                    Set.of(SentinelEngine.Capability.READ_TELEMETRY), "custom"));
        }
        assertEquals(29, catalog.list().size());
    }

    @Test
    void flowEnforcesPerStepAuthApprovalBindingIdempotencyRetriesAndCompensation() {
        AuditLedger audit = new AuditLedger();
        SentinelEngine sentinel = new SentinelEngine(audit, true);
        FlowEngine engine = new FlowEngine(sentinel, audit, 10);
        Instant now = Instant.parse("2026-12-30T12:00:00Z");

        AtomicBoolean rolledBack = new AtomicBoolean(false);
        AtomicInteger flakyAttempts = new AtomicInteger(0);

        List<FlowEngine.FlowStep> steps = List.of(
                new FlowEngine.FlowStep("step-1", SentinelEngine.Capability.READ_TELEMETRY, "jvm-1", "", false, 1,
                        () -> {
                            if (flakyAttempts.incrementAndGet() == 1) throw new RuntimeException("transient");
                            return "metrics-ok";
                        },
                        () -> rolledBack.set(true)),
                new FlowEngine.FlowStep("step-2", SentinelEngine.Capability.PROPOSE_TUNING, "jvm-1", "maxHeap=2g", true, 0,
                        () -> "proposed", null)
        );

        SentinelEngine.ScopedToken tok = new SentinelEngine.ScopedToken(
                "flow-1", "orch", Set.of(SentinelEngine.Capability.READ_TELEMETRY, SentinelEngine.Capability.PROPOSE_TUNING),
                now.plusSeconds(60), "fn1", 5);

        // Tampered approval params -> rejected AND triggers rollback of step-1!
        var badApproval = Map.of("step-2", new FlowEngine.Approval("a1", "step-2", FlowEngine.digestParams("step-2", "jvm-1", "maxHeap=64g"), now.plusSeconds(60), "ops"));
        long started = System.nanoTime();
        var failRes = engine.executeSequential("idem-fail", tok, steps, badApproval, now);
        assertFalse(failRes.succeeded());
        assertTrue(rolledBack.get());
        assertEquals(List.of("step-1"), failRes.compensatedSteps());

        // Community advisory-only step succeeds & second run with the same idempotency key deduplicates.
        // Real signed approvals are exercised in FlowSecurityIntegration.java.
        rolledBack.set(false);
        flakyAttempts.set(0);
        // The engine charges elapsed monotonic time to retries and compensation.
        // A fixed +1 second can move the next request behind the last authorization.
        Instant next = now.plusNanos(System.nanoTime() - started).plusMillis(1);
        SentinelEngine.ScopedToken tok2 = new SentinelEngine.ScopedToken(
                "flow-2", "orch", Set.of(SentinelEngine.Capability.READ_TELEMETRY, SentinelEngine.Capability.PROPOSE_TUNING),
                next.plusSeconds(60), "fn2", 5);
        List<FlowEngine.FlowStep> advisorySteps = List.of(steps.get(0),
                new FlowEngine.FlowStep("step-2", SentinelEngine.Capability.PROPOSE_TUNING, "jvm-1",
                        "maxHeap=2g", false, 0, () -> "proposed", null));
        var okRes = engine.executeSequential("idem-ok", tok2, advisorySteps, Map.of(), next);
        assertTrue(okRes.succeeded(), () -> okRes.outcomes().toString());
        assertFalse(okRes.deduplicated());
        assertEquals(2, okRes.outcomes().get(0).attempts());

        var dupRes = engine.executeSequential("idem-ok", tok2, advisorySteps, Map.of(), next);
        assertTrue(dupRes.deduplicated());
        assertTrue(audit.verifyIntegrity());
    }
}
