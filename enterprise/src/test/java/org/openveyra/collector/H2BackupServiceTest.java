package org.openveyra.collector;

import org.flywaydb.core.Flyway;
import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.nio.file.Path;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class H2BackupServiceTest {
    @TempDir
    Path temp;

    @Test
    void onlineH2BackupAndAuthenticatedRestorePreserveConsistentState() throws Exception {
        Path liveDb = temp.resolve("live").resolve("openveyra");
        JdbcDataSource ds = new JdbcDataSource();
        ds.setURL("jdbc:h2:file:" + liveDb.toAbsolutePath() + ";AUTO_SERVER=FALSE");
        ds.setUser("sa");
        ds.setPassword("");
        Flyway.configure().dataSource(ds).locations("classpath:db/migration-h2").load().migrate();
        JdbcTemplate jdbc = new JdbcTemplate(ds);
        JdbcFleetStore store = new JdbcFleetStore(jdbc, false, 60_000L, 10, 10, 100);

        long now = System.currentTimeMillis();
        String id1 = UUID.randomUUID().toString();
        String json1 = "{\"schemaVersion\":1,\"instanceId\":\"" + id1
                + "\",\"timestampEpochMs\":" + now
                + ",\"uptimeMs\":1000,\"heapUsedBytes\":100,\"heapCommittedBytes\":200,\"heapMaxBytes\":400,"
                + "\"liveThreads\":5,\"gcCollections\":1,\"gcCollectionTimeMs\":10,\"processCpuTimeNs\":1000}";
        assertTrue(store.save("alpha", Collector.parse(json1, now)));

        KeyGenerator kg = KeyGenerator.getInstance("HmacSHA256");
        SecretKey macKey = kg.generateKey();
        Path snapDir = temp.resolve("snapshot");
        // Online backup executed while liveDb remains open
        assertEquals(1, H2BackupService.createOnlineBackup(jdbc, snapDir, macKey).size());

        // Mutate live DB AFTER backup
        String id2 = UUID.randomUUID().toString();
        String json2 = json1.replace(id1, id2);
        assertTrue(store.save("alpha", Collector.parse(json2, now + 1000)));
        assertTrue(store.snapshot("alpha").contains(id2));

        // Restore into clean target dir and confirm exact point-in-time consistency (id1 present, id2 absent)
        Path restoreDir = temp.resolve("restored");
        H2BackupService.restoreOnlineBackup(snapDir, restoreDir, "openveyra", macKey);

        JdbcDataSource restoredDs = new JdbcDataSource();
        restoredDs.setURL("jdbc:h2:file:" + restoreDir.resolve("openveyra").toAbsolutePath() + ";AUTO_SERVER=FALSE");
        restoredDs.setUser("sa");
        restoredDs.setPassword("");
        JdbcFleetStore restoredStore = new JdbcFleetStore(new JdbcTemplate(restoredDs), false, 60_000L, 10, 10, 100);
        String restoredSnap = restoredStore.snapshot("alpha");
        assertTrue(restoredSnap.contains(id1));
        assertFalse(restoredSnap.contains(id2));

        // Wrong HMAC key must reject restore
        SecretKey wrongKey = kg.generateKey();
        assertThrows(SecurityException.class,
                () -> H2BackupService.restoreOnlineBackup(snapDir, temp.resolve("bad"), "openveyra", wrongKey));
    }
}
