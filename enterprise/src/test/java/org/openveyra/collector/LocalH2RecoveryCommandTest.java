package org.openveyra.collector;

import org.flywaydb.core.Flyway;
import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.io.IOException;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Assumptions;
import java.util.ArrayDeque;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;

class LocalH2RecoveryCommandTest {
    @TempDir Path temp;

    private static LocalH2RecoveryCommand.SecretPrompt inputs(String... values) {
        var queue = new ArrayDeque<char[]>();
        for (String value : values) queue.add(value.toCharArray());
        return label -> queue.remove();
    }

    @Test void stoppedDatabaseCustomCredentialsAndAuthenticatedRecoveryRoundtrip() throws Exception {
        Path database = temp.resolve("openveyra");
        var ds = new JdbcDataSource();
        ds.setURL("jdbc:h2:file:" + database + ";AUTO_SERVER=FALSE");
        ds.setUser("maintenance");
        ds.setPassword("test-only-db-password");
        Flyway.configure().dataSource(ds).locations("classpath:db/migration-h2").load().migrate();
        var store = new JdbcFleetStore(new JdbcTemplate(ds), false, 60000L, 10, 10, 100);
        long now = System.currentTimeMillis();
        String id = UUID.randomUUID().toString();
        String sample = "{\"schemaVersion\":1,\"instanceId\":\"" + id + "\",\"timestampEpochMs\":" + now
                + ",\"uptimeMs\":1000,\"heapUsedBytes\":100,\"heapCommittedBytes\":200,\"heapMaxBytes\":400,"
                + "\"liveThreads\":5,\"gcCollections\":1,\"gcCollectionTimeMs\":10,\"processCpuTimeNs\":1000}";
        assertTrue(store.save("alpha", Collector.parse(sample, now)));
        Path key = temp.resolve("keys/master.key");
        Path snapshot = temp.resolve("backed-up");
        Path restored = temp.resolve("restored");
        var output = new ByteArrayOutputStream();
        var out = new PrintStream(output);
        String pass = "test-only-recovery-passphrase", dbPass = "test-only-db-password";
        assertEquals(0, LocalH2RecoveryCommand.run(new String[]{"h2-backup",database.toString(),snapshot.toString(),
                "--db-user","maintenance"}, key, inputs(pass,pass,dbPass), out, out), output.toString());
        assertEquals(0, LocalH2RecoveryCommand.run(new String[]{"h2-verify",snapshot.toString()},
                key, inputs(pass), out, out));
        assertEquals(2, LocalH2RecoveryCommand.run(new String[]{"h2-verify",snapshot.toString()},
                key, inputs("wrong-test-passphrase"), out, out));
        Path scratch = Files.createDirectory(temp.resolve("scratch"));
        Path keep = Files.writeString(scratch.resolve("keep"), "do not change");
        Path sourceDb = database.resolveSibling("openveyra.mv.db");
        var digest = java.security.MessageDigest.getInstance("SHA-256");
        byte[] original = digest.digest(Files.readAllBytes(sourceDb));
        assertEquals(0, LocalH2RecoveryCommand.run(new String[]{"h2-check",snapshot.toString(),scratch.toString(),
                "--db-user","maintenance"}, key, inputs(pass,dbPass), out, out), output.toString());
        assertTrue(output.toString().contains("No database published"));
        assertArrayEquals(original,digest.digest(Files.readAllBytes(sourceDb)));
        try (var contents = Files.list(scratch)) { assertEquals(java.util.List.of(keep),contents.toList()); }
        assertEquals("do not change",Files.readString(keep));
        assertEquals(2, LocalH2RecoveryCommand.run(new String[]{"h2-check",snapshot.toString(),scratch.toString(),
                "--db-user","maintenance"}, key, inputs(pass,"incorrect-password"), out, out));
        try (var contents = Files.list(scratch)) { assertEquals(java.util.List.of(keep),contents.toList()); }
        assertEquals(2, LocalH2RecoveryCommand.run(new String[]{"h2-check",snapshot.toString(),snapshot.toString(),
                "--db-user","maintenance"}, key, inputs(pass,dbPass), out, out));
        assertEquals(0, LocalH2RecoveryCommand.run(new String[]{"h2-restore",snapshot.toString(),restored.toString(),"openveyra",
                "--db-user","maintenance"}, key, inputs(pass,dbPass), out, out), output.toString());
        var restoredDs = new JdbcDataSource();
        restoredDs.setURL("jdbc:h2:file:" + restored.resolve("openveyra") + ";IFEXISTS=TRUE");
        restoredDs.setUser("maintenance"); restoredDs.setPassword(dbPass);
        assertTrue(new JdbcFleetStore(new JdbcTemplate(restoredDs),false,60000L,10,10,100).snapshot("alpha").contains(id));
        assertEquals(2, LocalH2RecoveryCommand.run(new String[]{"h2-restore",snapshot.toString(),restored.toString(),"openveyra"},
                key, label->{fail("Existing target must be refused before prompting");return null;}, out, out));
        assertFalse(output.toString().contains(pass));
        assertFalse(output.toString().contains(dbPass));
        var zip = snapshot.resolve("openveyra-h2-online.zip");
        byte[] bytes = Files.readAllBytes(zip);
        bytes[0] ^= 1;
        Files.write(zip, bytes);
        assertEquals(2, LocalH2RecoveryCommand.run(new String[]{"h2-verify",snapshot.toString()}, key, inputs(pass), out, out));
        assertEquals(2, LocalH2RecoveryCommand.run(new String[]{"h2-restore",snapshot.toString(),temp.resolve("tampered").toString(),"openveyra",
                "--db-user","maintenance"},key,inputs(pass,dbPass),out,out));
        assertFalse(Files.exists(temp.resolve("tampered")));
        assertEquals(2, LocalH2RecoveryCommand.run(new String[]{"h2-check",snapshot.toString(),scratch.toString(),
                "--db-user","maintenance"}, key, inputs(pass,dbPass), out, out));
        try (var contents = Files.list(scratch)) { assertEquals(java.util.List.of(keep),contents.toList()); }
    }

    @Test void canonicalizesExistingDatabaseWithoutWeakeningPathChecks() throws Exception {
        Path base = temp.resolve("regular");
        Path file = Files.writeString(temp.resolve("regular.mv.db"), "path-only fixture");
        Path actual = LocalH2RecoveryCommand.existingDatabase(base);
        assertEquals(file.toRealPath(), actual.resolveSibling(actual.getFileName() + ".mv.db"));
        assertThrows(SecurityException.class, () -> LocalH2RecoveryCommand.existingDatabase(temp.resolve("missing")));
        assertThrows(SecurityException.class, () -> LocalH2RecoveryCommand.existingDatabase(temp.resolve("invalid;name")));
        Path folder = Files.createDirectory(temp.resolve("directory.mv.db"));
        assertThrows(SecurityException.class, () -> LocalH2RecoveryCommand.existingDatabase(folder.resolveSibling("directory")));
    }

    @Test void refusesSymbolicLinksToFileAndParentDirectory() throws Exception {
        Path actual = Files.createDirectory(temp.resolve("actual"));
        Path file = Files.writeString(actual.resolve("database.mv.db"), "path-only fixture");
        Path alias = temp.resolve("alias");
        Path fileAlias = temp.resolve("file-alias.mv.db");
        try {
            Files.createSymbolicLink(alias, actual);
            Files.createSymbolicLink(fileAlias, file);
        } catch (IOException | UnsupportedOperationException | SecurityException e) {
            Assumptions.assumeTrue(false, "Symbolic links unavailable on this filesystem");
        }
        assertThrows(SecurityException.class, () -> LocalH2RecoveryCommand.existingDatabase(alias.resolve("database")));
        assertThrows(SecurityException.class, () -> LocalH2RecoveryCommand.existingDatabase(fileAlias.resolveSibling("file-alias")));
    }

    @Test void refusesWindowsJunctionToExistingDatabase() throws Exception {
        Assumptions.assumeTrue(System.getProperty("os.name").startsWith("Windows"));
        Path actual = Files.createDirectory(temp.resolve("actual"));
        Files.writeString(actual.resolve("database.mv.db"), "path-only fixture");
        Path junction = temp.resolve("junction");
        // Junctions do not require the symbolic-link privilege on ordinary NTFS.
        Process p = new ProcessBuilder("cmd.exe", "/d", "/c", "mklink", "/J",
                junction.toString(), actual.toString()).redirectErrorStream(true).start();
        try {
            assertTrue(p.waitFor(20, TimeUnit.SECONDS), "Junction fixture timed out");
            assertEquals(0, p.exitValue(), "Junction fixture creation failed");
            assertTrue(Files.exists(junction.resolve("database.mv.db")));
            assertThrows(SecurityException.class, () -> LocalH2RecoveryCommand.existingDatabase(junction.resolve("database")));
        } finally {
            p.destroyForcibly();
            // Delete the link itself, not its target.
            Files.deleteIfExists(junction);
        }
    }

    @Test void refusesInvalidPathsMissingDatabaseAndUnavailableConsoleWithoutKeyCreation() {
        Path key = temp.resolve("keys/master.key");
        var out = new PrintStream(new ByteArrayOutputStream());
        LocalH2RecoveryCommand.SecretPrompt noPrompt=label->{fail("Denied inputs must not prompt");return null;};
        assertEquals(2,LocalH2RecoveryCommand.run(new String[]{"h2-backup",temp.resolve("missing").toString(),temp.resolve("snapshot").toString()},key,noPrompt,out,out));
        assertEquals(2,LocalH2RecoveryCommand.run(new String[]{"h2-backup","db;INIT=bad",temp.resolve("snapshot").toString()},key,noPrompt,out,out));
        assertEquals(2,LocalH2RecoveryCommand.run(new String[]{"h2-verify",temp.resolve("snapshot").toString()},key,null,out,out));
        assertEquals(2, LocalH2RecoveryCommand.run(new String[]{"h2-check",temp.resolve("snapshot").toString(),
                temp.resolve("missing-scratch").toString()},key,noPrompt,out,out));
        assertFalse(Files.exists(key));
    }
}
