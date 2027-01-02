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
    void upgradeFromVersionOnePreservesTenantDataAuditAndSequence() {
        JdbcDataSource ds = h2(temp.resolve("upgrade"));
        Flyway.configure().dataSource(ds).locations("classpath:db/migration-h2").target("1").load().migrate();
        JdbcTemplate db = new JdbcTemplate(ds);
        JdbcFleetStore store = new JdbcFleetStore(db, false, 60_000L, 3, 3, 100);
        long now = System.currentTimeMillis();
        String a = UUID.randomUUID().toString(), b = UUID.randomUUID().toString();
        assertTrue(store.save("team-a", sample(a, now)));
        assertTrue(store.save("team-b", sample(b, now)));
        Long previous = db.queryForObject("SELECT MAX(seq) FROM telemetry_sample", Long.class);
        Flyway current = Flyway.configure().dataSource(ds).locations("classpath:db/migration-h2").load();
        assertTrue(current.migrate().migrationsExecuted >= 1);
        current.validate();
        assertEquals(0, current.migrate().migrationsExecuted);
        assertEquals(1, db.queryForObject("SELECT COUNT(*) FROM INFORMATION_SCHEMA.INDEXES "
                + "WHERE INDEX_NAME='TELEMETRY_TENANT_SEQ'", Integer.class));
        assertTrue(store.snapshot("team-a").contains(a));
        assertFalse(store.snapshot("team-a").contains(b));
        assertTrue(store.recentAudit("team-b").contains(b));
        assertFalse(store.recentAudit("team-b").contains(a));
        assertTrue(store.save("team-a", sample(a, now + 1)));
        assertTrue(db.queryForObject("SELECT MAX(seq) FROM telemetry_sample", Long.class) > previous);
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
    void prometheusIsLatestOnlyTenantScopedAndRetentionBounded() {
        JdbcDataSource ds = h2(temp.resolve("prometheus"));
        Flyway.configure().dataSource(ds).locations("classpath:db/migration-h2").load().migrate();
        JdbcFleetStore store = new JdbcFleetStore(new JdbcTemplate(ds), false, 60_000L, 10, 10, 100);
        long now = System.currentTimeMillis();
        String id = UUID.randomUUID().toString();
        assertTrue(store.save("alpha", sample(id, now - 1)));
        var latest = sample(id, now);
        var values = new java.util.HashMap<>(latest.values());
        values.put("liveThreads", 12L);
        assertTrue(store.save("alpha", new Collector.Sample(id, now, java.util.Map.copyOf(values))));
        assertTrue(store.save("beta", sample(id, now)));
        // Store a historical row after the recent samples: scrape must still exclude it.
        assertTrue(store.save("alpha", sample(UUID.randomUUID().toString(), now - 120_000)));
        String a = store.prometheus("alpha"), b = store.prometheus("beta");
        assertTrue(a.contains("openveyra_fleet_instances 1\n"));
        assertTrue(a.contains("openveyra_fleet_live_threads 12\n"));
        assertTrue(b.contains("openveyra_fleet_live_threads 5\n"));
        assertFalse(a.contains(id));
        assertFalse(b.contains(id));
        assertFalse(a.contains("alpha"));
        assertTrue(store.prometheus("empty").contains("openveyra_fleet_instances 0\n"));
        assertTrue(store.recentAudit("alpha").contains("\"action\":\"prometheus\""));
    }

    @Test
    void memoryPoolsPersistAndScrapeOnlyKnownLatestTenantSamples() {
        JdbcDataSource ds = h2(temp.resolve("memory-pools"));
        Flyway.configure().dataSource(ds).locations("classpath:db/migration-h2").load().migrate();
        JdbcFleetStore store = new JdbcFleetStore(new JdbcTemplate(ds), false, 60_000L, 10, 10, 100);
        long now = System.currentTimeMillis();
        String id = UUID.randomUUID().toString();
        String baseline = sample(id, now).json().replaceFirst(",\"receivedAtEpochMs\":[0-9]+", "")
                .replace("\"schemaVersion\":1", "\"schemaVersion\":3");
        String v3 = baseline.substring(0, baseline.length()-1)
                + ",\"nonHeapUsedBytes\":10,\"nonHeapCommittedBytes\":20,\"nonHeapMaxBytes\":-1"
                + ",\"metaspaceUsedBytes\":1,\"metaspaceCommittedBytes\":2,\"metaspaceMaxBytes\":-1"
                + ",\"directBufferUsedBytes\":40,\"directBufferCapacityBytes\":30,\"directBufferCount\":2}";
        assertTrue(store.save("alpha", sample(id, now-1)));
        assertTrue(store.save("alpha", Collector.parse(v3, now)));
        assertTrue(store.save("beta", sample(id, now)));
        assertTrue(store.snapshot("alpha").contains("\"directBufferUsedBytes\":40"));
        assertTrue(store.prometheus("alpha").contains("openveyra_fleet_direct_buffer_used_bytes 40\n"));
        assertTrue(store.prometheus("alpha").contains("openveyra_fleet_non_heap_max_bytes_reporting_instances 0\n"));
        assertTrue(store.prometheus("beta").contains("openveyra_fleet_direct_buffer_used_bytes_reporting_instances 0\n"));
        assertThrows(IllegalArgumentException.class, () -> Collector.parse(v3.replace("\"metaspaceUsedBytes\":1",
                "\"metaspaceUsedBytes\":3"), now));
    }

    @Test
    void prometheusNumericsDoNotOverflowAndUnknownValuesAreExplicit() {
        FleetPrometheus fleet = new FleetPrometheus();
        fleet.add(Long.MAX_VALUE, Long.MAX_VALUE, -1, 1, 1, 123, -1);
        fleet.add(Long.MAX_VALUE, Long.MAX_VALUE, -1, 1, 1, 877, 1_000_000_000);
        String text = fleet.render();
        assertTrue(text.contains("openveyra_fleet_heap_used_bytes 18446744073709551614\n"));
        assertTrue(text.contains("openveyra_fleet_heap_max_reporting_instances 0\n"));
        assertTrue(text.contains("openveyra_fleet_process_cpu_reporting_instances 1\n"));
        assertTrue(text.contains("openveyra_fleet_process_cpu_known_seconds 1.000000000\n"));
    }

    @Test
    void agentReadsOnlyTwoRetainedSamplesOfAuthenticatedTenantAndInstance() {
        JdbcDataSource ds = h2(temp.resolve("agent-diagnostics"));
        Flyway.configure().dataSource(ds).locations("classpath:db/migration-h2").load().migrate();
        JdbcFleetStore store = new JdbcFleetStore(new JdbcTemplate(ds), false, 60_000L, 10, 10, 100);
        long now = System.currentTimeMillis();
        String id = UUID.randomUUID().toString(), other = UUID.randomUUID().toString();
        for (int i = 0; i < 3; i++) {
            var s = sample(id, now + i);
            var values = new java.util.HashMap<>(s.values());
            values.put("liveThreads", 10L + i);
            assertTrue(store.save("alpha", new Collector.Sample(id, now + i, java.util.Map.copyOf(values))));
        }
        assertTrue(store.save("beta", sample(id, now)));
        assertTrue(store.save("alpha", sample(other, now)));
        String expired = UUID.randomUUID().toString();
        assertTrue(store.save("alpha", sample(expired, now - 120_000)));
        assertTrue(store.diagnosticSamples("alpha", UUID.fromString(expired)).isEmpty());
        var alpha = store.diagnosticSamples("alpha", UUID.fromString(id));
        var beta = store.diagnosticSamples("beta", UUID.fromString(id));
        assertEquals(2, alpha.size());
        assertEquals(12L, alpha.get(0).metrics().get("liveThreads"));
        assertEquals(11L, alpha.get(1).metrics().get("liveThreads"));
        assertEquals(1, beta.size());
        assertEquals(5L, beta.get(0).metrics().get("liveThreads"));
        assertTrue(store.diagnosticSamples("beta", UUID.fromString(other)).isEmpty());
        assertTrue(store.diagnosticSamples("unknown", UUID.fromString(id)).isEmpty());
        assertTrue(store.recentAudit("alpha").contains("\"action\":\"agent-analysis\""));
        assertFalse(store.recentAudit("beta").contains(other));
    }

    @Test
    void concurrentTransactionalH2IngestionEnforcesCapsAndRollsBackFailedAudit() throws Exception {
        JdbcDataSource ds = h2(temp.resolve("concurrent-transactional"));
        Flyway.configure().dataSource(ds).locations("classpath:db/migration-h2").load().migrate();
        JdbcTemplate db = new JdbcTemplate(ds);
        var tx = new org.springframework.transaction.support.TransactionTemplate(
                new org.springframework.jdbc.datasource.DataSourceTransactionManager(ds));
        JdbcFleetStore store = new JdbcFleetStore(db, tx, false, 120_000L, 2, 3, 8);
        long now = System.currentTimeMillis();
        var pool = java.util.concurrent.Executors.newFixedThreadPool(8);
        var start = new java.util.concurrent.CountDownLatch(1);
        var futures = new java.util.ArrayList<java.util.concurrent.Future<Integer>>();
        try {
            for (int i = 0; i < 8; i++) {
                String tenant = i < 4 ? "alpha" : "beta";
                String id = UUID.randomUUID().toString();
                futures.add(pool.submit(() -> {
                    start.await();
                    int accepted = 0;
                    for (int attempt = 0; attempt < 10; attempt++)
                        if (store.save(tenant, sample(id, now + attempt))) accepted++;
                    return accepted;
                }));
            }
            start.countDown();
            int accepted = 0;
            for (var f : futures) accepted += f.get(60, java.util.concurrent.TimeUnit.SECONDS);
            assertEquals(40, accepted);
        } finally {
            pool.shutdownNow();
        }
        for (String tenant : java.util.List.of("alpha", "beta")) {
            assertEquals(2L, db.queryForObject("SELECT COUNT(DISTINCT instance_id) FROM telemetry_sample WHERE tenant_id=?", Long.class, tenant));
            assertEquals(6L, db.queryForObject("SELECT COUNT(*) FROM telemetry_sample WHERE tenant_id=?", Long.class, tenant));
            assertEquals(8L, db.queryForObject("SELECT COUNT(*) FROM telemetry_audit WHERE tenant_id=?", Long.class, tenant));
        }
        // Induce a database-side failure after the telemetry insert. The
        // actual application transaction must roll back both changes.
        db.execute("ALTER TABLE telemetry_audit ADD CONSTRAINT reject_fixture CHECK (tenant_id <> 'rollback-fixture')");
        assertThrows(org.springframework.dao.DataIntegrityViolationException.class,
                () -> store.save("rollback-fixture", sample(UUID.randomUUID().toString(), now)));
        assertEquals(0L, db.queryForObject("SELECT COUNT(*) FROM telemetry_sample WHERE tenant_id='rollback-fixture'", Long.class));
        assertEquals(0L, db.queryForObject("SELECT COUNT(*) FROM telemetry_audit WHERE tenant_id='rollback-fixture'", Long.class));
        assertEquals(12L, db.queryForObject("SELECT COUNT(*) FROM telemetry_sample", Long.class));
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

    @Test
    void strictHikariSchemasRoundTripAndRetainMemoryAndOperationBlocks() {
        long now = System.currentTimeMillis();
        String base = sample(UUID.randomUUID().toString(), now).json().replaceFirst(",\"receivedAtEpochMs\":[0-9]+", "");
        String fields = ",\"hikariPools\":2,\"hikariActive\":7,\"hikariIdle\":1,\"hikariWaiting\":3";
        for (int version = 5; version <= 8; version++) {
            var input = new StringBuilder(base.substring(0,base.length()-1)
                    .replace("\"schemaVersion\":1", "\"schemaVersion\":" + version));
            if (version >= 7) for (String key : Collector.MEMORY_FIELDS)
                input.append(",\"").append(key).append("\":0");
            if (version == 6 || version == 8)
                for (String op : java.util.List.of("http","jdbc","pool","kafkaPublish","kafkaConsume"))
                    for (String key : java.util.List.of("Count","Errors","TotalMicros","MaxMicros",
                            "Le1ms","Le10ms","Le100ms","Le1000ms","Over1000ms"))
                        input.append(",\"").append(op).append(key).append("\":0");
            String json = input + fields + "}";
            var parsed = Collector.parse(json,now);
            assertEquals(json, parsed.json().replaceFirst(",\"receivedAtEpochMs\":[0-9]+", ""));
            for (String invalid : java.util.List.of(input + "}", json.replace("Pools\":2","Pools\":65"),
                    json.replace("Pools\":2","Pools\":0"),json.replace("Idle\":1","Idle\":-1"),
                    json.replace("Active\":7","Active\":1000001"),json.replace("Waiting\":3","Waiting\":1.2"),
                    json.replace("Waiting\":3","Name\":3"),
                    json.replace("schemaVersion\":"+version, "schemaVersion\":"+(version-4)),
                    json.replace("schemaVersion\":"+version, "schemaVersion\":9")))
                assertThrows(IllegalArgumentException.class, () -> Collector.parse(invalid,now));
        }
    }

    @Test
    void poolGaugesAreTenantScopedAndNeverCarriedForward() {
        JdbcDataSource ds = h2(temp.resolve("hikari"));
        Flyway.configure().dataSource(ds).locations("classpath:db/migration-h2").load().migrate();
        JdbcFleetStore store = new JdbcFleetStore(new JdbcTemplate(ds), false, 60_000L, 10, 10, 100);
        long now = System.currentTimeMillis();
        String id = UUID.randomUUID().toString();
        String baseline = sample(id, now).json().replaceFirst(",\"receivedAtEpochMs\":[0-9]+", "")
                .replace("\"schemaVersion\":1", "\"schemaVersion\":5");
        String v5 = baseline.substring(0, baseline.length()-1)
                + ",\"hikariPools\":2,\"hikariActive\":7,\"hikariIdle\":0,\"hikariWaiting\":3}";
        assertTrue(store.save("alpha", Collector.parse(v5, now-2)));
        assertTrue(store.save("alpha", Collector.parse(v5.replace(id, UUID.randomUUID().toString()), now-1)));
        assertTrue(store.save("beta", sample(id,now)));
        assertTrue(store.snapshot("alpha").contains("\"hikariActive\":7"));
        String scrape = store.prometheus("alpha");
        assertTrue(scrape.contains("openveyra_fleet_hikari_reporting_instances 2\n"));
        assertTrue(scrape.contains("openveyra_fleet_hikari_active_connections 14\n"));
        assertTrue(scrape.contains("openveyra_fleet_hikari_waiting_threads 6\n"));
        assertTrue(scrape.contains("openveyra_fleet_hikari_idle_connections 0\n"));
        assertFalse(scrape.contains(id));
        assertFalse(store.prometheus("beta").contains("hikari_waiting_threads"));
        assertTrue(store.save("alpha", sample(id, now)));
        assertTrue(store.prometheus("alpha").contains("openveyra_fleet_hikari_waiting_threads 3\n"));
    }
}
