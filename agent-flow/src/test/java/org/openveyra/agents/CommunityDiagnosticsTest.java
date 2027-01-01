package org.openveyra.agents;

import org.junit.jupiter.api.Test;
import org.openveyra.security.SentinelEngine;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class CommunityDiagnosticsTest {
    private static final String ID = UUID.randomUUID().toString();
    private static CommunityDiagnostics.Sample sample(long uptime, long gc, long threads, boolean operations) {
        var data = new HashMap<>(Map.of("uptimeMs", uptime, "heapUsedBytes", 90L, "heapCommittedBytes", 100L,
                "heapMaxBytes", 100L, "gcCollections", gc / 100, "gcCollectionTimeMs", gc, "liveThreads", threads));
        if (operations) for (String prefix : List.of("http", "jdbc")) {
            data.put(prefix + "Count", 20L); data.put(prefix + "Errors", 2L);
            data.put(prefix + "TotalMicros", 200_000L); data.put(prefix + "MaxMicros", 25_000L);
        }
        return new CommunityDiagnostics.Sample(1000L + uptime, data);
    }

    @Test
    void executesSixRealOrderedReportsThroughSentinelAndFlow() {
        var plan = CommunityDiagnostics.parsePlan("thread-analysis,gc-analysis,jvm-diagnostic,memory-analysis,spring-boot-diagnostic,database-diagnostic");
        AtomicInteger reads = new AtomicInteger();
        var result = CommunityDiagnostics.run(plan, ID, () -> {
            reads.incrementAndGet();
            return List.of(sample(2000, 300, 55, true), sample(1000, 100, 20, true));
        }, true, () -> false);
        assertEquals(1, reads.get());
        assertTrue(result.succeeded());
        assertTrue(result.auditIntegrityOk());
        assertTrue(result.advisoryOnly());
        assertEquals(plan, result.reports().stream().map(CommunityDiagnostics.Report::agentId).toList());
        assertEquals(6, result.steps().size());
        assertTrue(result.reports().stream().allMatch(r -> r.status() == CommunityDiagnostics.Status.ATTENTION));
        assertEquals(20.0, result.reports().get(1).metrics().get("aggregateGcTimePct"));
        assertEquals(35L, result.reports().get(0).metrics().get("liveThreadDelta"));
        assertEquals(10.0, result.reports().get(4).metrics().get("meanDurationMs"));
    }

    @Test
    void parallelReadOnlyAgentsShareOneSnapshotAndRetainPlanOrder() {
        var plan = CommunityDiagnostics.parsePlan("thread-analysis,gc-analysis,jvm-diagnostic,memory-analysis,spring-boot-diagnostic,database-diagnostic");
        AtomicInteger reads = new AtomicInteger();
        var result = CommunityDiagnostics.run(plan, ID, () -> {
            reads.incrementAndGet();
            return List.of(sample(2000, 300, 55, true), sample(1000, 100, 20, true));
        }, true, () -> false, CommunityDiagnostics.Mode.PARALLEL);
        assertEquals(1, reads.get());
        assertTrue(result.succeeded());
        assertTrue(result.auditIntegrityOk());
        assertEquals("parallel", result.mode());
        assertEquals(plan, result.reports().stream().map(CommunityDiagnostics.Report::agentId).toList());
        assertEquals(6, result.steps().size());
        assertEquals(20.0, result.reports().get(1).metrics().get("aggregateGcTimePct"));
        assertThrows(IllegalArgumentException.class, () -> CommunityDiagnostics.parseMode("shell"));
        assertThrows(SecurityException.class, () -> CommunityDiagnostics.run(plan, ID,
                () -> { throw new AssertionError("stopped plan accessed tenant data"); }, true, () -> true,
                CommunityDiagnostics.Mode.PARALLEL));
    }

    @Test
    void unavailableAndResetCountersAreNotReportedAsZeroOrHealthy() {
        var result = CommunityDiagnostics.run(CommunityDiagnostics.parsePlan("all"), ID,
                () -> List.of(sample(1000, 100, 5, false), sample(2000, 300, 10, false)), true, () -> false);
        assertTrue(result.succeeded());
        var reports = result.reports();
        assertEquals(CommunityDiagnostics.Status.INSUFFICIENT_DATA, reports.get(1).status());
        assertFalse(reports.get(1).metrics().containsKey("aggregateGcTimePct"));
        assertEquals(CommunityDiagnostics.Status.INSUFFICIENT_DATA, reports.get(4).status());
        assertEquals(CommunityDiagnostics.Status.INSUFFICIENT_DATA, reports.get(5).status());
    }

    @Test
    void rejectsUnknownDuplicateAndStoppedPlansBeforeReading() {
        for (String bad : List.of("", "all,jvm-diagnostic", "jvm-diagnostic,jvm-diagnostic", "EXEC_SHELL",
                "java-security", "../jvm-diagnostic", "x".repeat(161))) {
            assertThrows(IllegalArgumentException.class, () -> CommunityDiagnostics.parsePlan(bad));
        }
        AtomicInteger reads = new AtomicInteger();
        assertThrows(SecurityException.class, () -> CommunityDiagnostics.run(List.of("gc-analysis"), ID,
                () -> { reads.incrementAndGet(); return List.of(); }, true, () -> true));
        assertEquals(0, reads.get());
        assertThrows(java.util.NoSuchElementException.class, () -> CommunityDiagnostics.run(List.of("gc-analysis"),
                ID, List::of, true, () -> false));
        assertThrows(IllegalArgumentException.class, () -> CommunityDiagnostics.run(List.of("EXEC_SHELL"), ID,
                () -> { reads.incrementAndGet(); return List.of(); }, true, () -> false));
        assertEquals(0, reads.get());
    }

    @Test
    void customRegistrationCannotReplaceBuiltinIdentity() {
        var catalog = new AgentCatalog();
        assertThrows(IllegalArgumentException.class, () -> catalog.registerCustom(new AgentCatalog.AgentDefinition(
                "jvm-diagnostic", "Impostor", "1.0", "Community",
                Set.of(SentinelEngine.Capability.INVOKE_EXTERNAL_AI), "custom")));
        assertEquals("JVM Diagnostic Agent", catalog.get("jvm-diagnostic").name());
    }

    @Test void waitersAreEvidenceNotJdbcTimings() {
        for (long waiters : List.of(0L, 2L, -1L)) {
            var data = new CommunityDiagnostics.Sample(1000L, Map.of("schemaVersion",5L,"hikariPools",2L,
                    "hikariActive",8L,"hikariIdle",0L,"hikariWaiting",waiters));
            var diagnostic = CommunityDiagnostics.run(List.of("database-diagnostic"), ID,
                    () -> List.of(data), true, () -> false).reports().get(0);
            assertEquals(waiters < 0 ? CommunityDiagnostics.Status.INSUFFICIENT_DATA :
                    waiters > 0 ? CommunityDiagnostics.Status.ATTENTION : CommunityDiagnostics.Status.OBSERVED,
                    diagnostic.status());
            assertFalse(diagnostic.metrics().containsKey("meanDurationMs"));
            assertEquals(waiters >= 0, diagnostic.metrics().containsKey("hikariWaiting"));
        }
    }
}
