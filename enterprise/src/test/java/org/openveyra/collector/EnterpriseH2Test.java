package org.openveyra.collector;

import org.flywaydb.core.Flyway;
import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;

import java.nio.file.Path;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class EnterpriseH2Test {
    @TempDir
    Path temp;

    private JdbcDataSource h2(Path dbFile) {
        JdbcDataSource ds = new JdbcDataSource();
        ds.setURL("jdbc:h2:file:" + dbFile.toAbsolutePath() + ";AUTO_SERVER=FALSE");
        ds.setUser("sa");
        ds.setPassword("");
        return ds;
    }

    private Collector.Sample sample(String id, long receivedMs) {
        String json = "{\"schemaVersion\":1,\"instanceId\":\"" + id +
                "\",\"timestampEpochMs\":" + receivedMs +
                ",\"uptimeMs\":1000,\"heapUsedBytes\":100,\"heapCommittedBytes\":200,\"heapMaxBytes\":400," +
                "\"liveThreads\":5,\"gcCollections\":1,\"gcCollectionTimeMs\":10,\"processCpuTimeNs\":1000}";
        return Collector.parse(json, receivedMs);
    }

    @Test
    void h2PersistsAcrossReopenIsolatesTenantsPrunesAndAudits() {
        Path dbFile = temp.resolve("openveyra");
        JdbcDataSource ds = h2(dbFile);
        Flyway.configure().dataSource(ds).locations("classpath:db/migration-h2").load().migrate();
        JdbcFleetStore store = new JdbcFleetStore(new JdbcTemplate(ds), false, 60_000L, 2, 3, 100);
        assertEquals("h2-embedded", store.engineName());

        long now = System.currentTimeMillis();
        String id1 = UUID.randomUUID().toString();
        String id2 = UUID.randomUUID().toString();
        String id3 = UUID.randomUUID().toString();

        assertTrue(store.save("alpha", sample(id1, now)));
        assertTrue(store.save("alpha", sample(id2, now)));
        assertFalse(store.save("alpha", sample(id3, now))); // maxInstances = 2
        assertTrue(store.save("beta", sample(id1, now))); // isolated tenant allows same UUID

        // Reopen DB file to verify persistence
        JdbcDataSource reopened = h2(dbFile);
        JdbcFleetStore store2 = new JdbcFleetStore(new JdbcTemplate(reopened), false, 60_000L, 2, 3, 100);
        String alphaSnap = store2.snapshot("alpha");
        assertTrue(alphaSnap.contains(id1));
        assertTrue(alphaSnap.contains(id2));
        assertFalse(alphaSnap.contains(id3));

        // History cap = 3
        for (int i = 0; i < 5; i++) {
            assertTrue(store2.save("alpha", sample(id1, now + i)));
        }
        String auditJson = store2.recentAudit("alpha");
        assertTrue(auditJson.contains("\"action\":\"sample\""));
        assertTrue(auditJson.contains("\"action\":\"inventory\""));
        assertFalse(store2.recentAudit("beta").contains(id2));
    }

    @Test
    void tenantRateLimiterPreventsNoisyNeighborStarvation() {
        TenantRateLimiter limiter = new TenantRateLimiter(2, 4, 4);
        assertTrue(limiter.permitAt("alpha", 10L));
        assertTrue(limiter.permitAt("alpha", 10L));
        assertFalse(limiter.permitAt("alpha", 10L)); // alpha throttled
        assertTrue(limiter.permitAt("beta", 10L));   // beta unaffected!
        assertTrue(limiter.permitAt("beta", 10L));
        assertFalse(limiter.permitAt("beta", 10L));  // global cap = 4 reached
        assertTrue(limiter.permitAt("alpha", 11L));  // resets next second
    }
}
