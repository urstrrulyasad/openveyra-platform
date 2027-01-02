package org.openveyra.collector;

import org.flywaydb.core.Flyway;
import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;

import javax.crypto.KeyGenerator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.zip.ZipFile;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.util.ArrayDeque;

import static org.junit.jupiter.api.Assertions.*;

class H2StagedLifecycleTest {
    @TempDir Path root;
    private static final String USER="fixture-admin", DBPASS="fixture-only-h2", PASS="synthetic-recovery-key";

    private static JdbcDataSource fixture(Path base,int delay,boolean reader) throws Exception {
        var source=new JdbcDataSource();
        source.setURL("jdbc:h2:file:"+base+";AUTO_SERVER=FALSE");
        source.setUser(USER);source.setPassword(DBPASS);
        Flyway.configure().dataSource(source).locations("classpath:db/migration-h2").target("1").load().migrate();
        try(var conn=source.getConnection();var st=conn.createStatement()) {
            if(reader) {
                st.execute("CREATE USER fixture_reader PASSWORD 'fixture-reader-password'");
                st.execute("GRANT SELECT ON telemetry_audit, telemetry_sample TO fixture_reader");
            }
            st.execute("SET DB_CLOSE_DELAY "+delay);
            st.execute("SHUTDOWN");
        }
        return source;
    }
    private static void stopSyntheticSource(JdbcDataSource source) throws Exception {
        // This is the synthetic source fixture's own admin connection, not a
        // recovery service operation. The online backup primitive is unchanged.
        try(var c=source.getConnection();var st=c.createStatement()) {st.execute("SHUTDOWN");}
    }
    private static void assertStoredDelay(Path base,int expected) throws Exception {
        Path inspection=base.resolveSibling("settings-inspection");
        Path inspectionFile=inspection.resolveSibling("settings-inspection.mv.db");
        Files.copy(base.resolveSibling(base.getFileName()+".mv.db"),inspectionFile);
        try(var c=DriverManager.getConnection("jdbc:h2:file:"+inspection+";IFEXISTS=TRUE;AUTO_SERVER=FALSE",USER,DBPASS);
            var st=c.createStatement()) {
            try(var rows=st.executeQuery("SELECT SETTING_VALUE FROM INFORMATION_SCHEMA.SETTINGS WHERE SETTING_NAME='DB_CLOSE_DELAY'")) {
                assertTrue(rows.next());assertEquals(expected,rows.getInt(1));
            }
            st.execute("SHUTDOWN");
        } finally { Files.delete(inspectionFile); }
    }
    private static byte[] archivedDatabase(Path snapshot) throws Exception {
        try(var zip=new ZipFile(snapshot.resolve("openveyra-h2-online.zip").toFile());
            var in=zip.getInputStream(zip.entries().nextElement())) {return in.readAllBytes();}
    }
    @Test void positiveAndIndefiniteDelayStayPersistedButStagedOperationsCloseBeforeSuccess() throws Exception {
        for(int delay : new int[]{8,-1}) {
            Path dir=Files.createDirectory(root.resolve("case-"+delay)),base=dir.resolve("source"),snapshot=dir.resolve("backup");
            var source=fixture(base,delay,false);
            var key=KeyGenerator.getInstance("HmacSHA256").generateKey();
            String id=H2BackupService.createOnlineBackup(new JdbcTemplate(source),snapshot,key);
            stopSyntheticSource(source);
            byte[] original=Files.readAllBytes(dir.resolve("source.mv.db")), archive=Files.readAllBytes(snapshot.resolve("openveyra-h2-online.zip"));
            byte[] archived=archivedDatabase(snapshot);
            Path scratch=Files.createDirectory(dir.resolve("scratch"));
            H2BackupService.checkOnlineBackup(snapshot,scratch,key,USER,DBPASS,id);
            try(var entries=Files.list(scratch)) {assertEquals(0,entries.count());}
            Path restore=dir.resolve("restore"), upgraded=dir.resolve("upgrade");
            H2BackupService.restoreOnlineBackup(snapshot,restore,"openveyra",key,USER,DBPASS,id);
            H2StagedLifecycle.requireClosedFile(restore.resolve("openveyra.mv.db"));
            assertArrayEquals(archived,Files.readAllBytes(restore.resolve("openveyra.mv.db")),"Read-only restore must preserve extracted bytes");
            assertStoredDelay(restore.resolve("openveyra"),delay);
            H2StagedLifecycle.requireClosedFile(restore.resolve("openveyra.mv.db"));
            H2BackupService.upgradeCopy(snapshot,upgraded,"openveyra",key,USER,DBPASS,id);
            H2StagedLifecycle.requireClosedFile(upgraded.resolve("openveyra.mv.db"));
            assertStoredDelay(upgraded.resolve("openveyra"),delay);
            H2StagedLifecycle.requireClosedFile(upgraded.resolve("openveyra.mv.db"));
            try(var c=DriverManager.getConnection("jdbc:h2:file:"+upgraded.resolve("openveyra")+";IFEXISTS=TRUE;ACCESS_MODE_DATA=r",USER,DBPASS);
                var st=c.createStatement()) {
                try(var rows=st.executeQuery("SELECT COUNT(*) FROM \"flyway_schema_history\" WHERE \"version\"='2' AND \"success\"")) {
                    assertTrue(rows.next());assertEquals(1,rows.getInt(1));
                }
                st.execute("SHUTDOWN");
            }
            assertArrayEquals(original,Files.readAllBytes(dir.resolve("source.mv.db")));
            assertArrayEquals(archive,Files.readAllBytes(snapshot.resolve("openveyra-h2-online.zip")));
            assertTrue(org.openveyra.security.RecoveryManager.verifyPinnedSnapshot(snapshot,key,id));
        }
    }

    @Test void carriedDelayReadOnlyClosureStillRequiresExistingAdministrator() throws Exception {
        Path stage = Files.createDirectory(root.resolve(".openveyra-recovery-readonly-admin")).toRealPath();
        Path base = stage.resolve("source");
        Path db = stage.resolve("source.mv.db");
        fixture(base, -1, true);
        byte[] before = Files.readAllBytes(db);
        String ro = "jdbc:h2:file:" + base + ";IFEXISTS=TRUE;AUTO_SERVER=FALSE;ACCESS_MODE_DATA=r";
        try (var keeper = DriverManager.getConnection(ro,"fixture_reader","fixture-reader-password")) {
            var lifecycle = new H2StagedLifecycle(keeper,db,true);
            var refusal = assertThrows(java.sql.SQLException.class, lifecycle::close);
            assertEquals("Delayed staged H2 recovery requires existing shutdown authorization", refusal.getMessage());
        }
        assertThrows(H2StagedLifecycle.RetainedLocalLock.class, () -> H2StagedLifecycle.requireClosedFile(db));
        // Only the fixture's existing administrator can shut down the same
        // synthetic read-only store after the refusal. No user or setting changes.
        try (var keeper = DriverManager.getConnection(ro,USER,DBPASS);
             var lifecycle = new H2StagedLifecycle(keeper,db,true)) {
            lifecycle.identity().requireReadOnly();
        }
        H2StagedLifecycle.requireClosedFile(db);
        assertArrayEquals(before, Files.readAllBytes(db));
    }

    @Test void nonAdminIndefiniteStoreRefusesAndRetainsPrivateWorkspaceUntilProcessExit() throws Exception {
        Path childRoot=Files.createDirectory(root.resolve("nonadmin"));
        Path java=Path.of(System.getProperty("java.home"),"bin",System.getProperty("os.name").startsWith("Windows")?"java.exe":"java");
        String cp=System.getProperty("surefire.test.class.path",System.getProperty("java.class.path"));
        var child=new ProcessBuilder(java.toString(),"-XX:ActiveProcessorCount=2","-Xmx256m","-cp",cp,
                H2StagedLifecycleTest.class.getName(),childRoot.toString())
                .redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start();
        try {
            assertTrue(child.waitFor(60,TimeUnit.SECONDS),"Synthetic refusal subprocess exceeded deadline");
            assertEquals(0,child.exitValue());
        } finally {if(child.isAlive()){child.destroyForcibly();assertTrue(child.waitFor(5,TimeUnit.SECONDS));}}
        Path scratch=childRoot.resolve("scratch");
        try(var entries=Files.list(scratch)) {
            var retained=entries.toList();assertEquals(1,retained.size());
            H2StagedLifecycle.requireClosedFile(retained.get(0).resolve("openveyra-check.mv.db"));
        }
    }

    public static void main(String[] args) throws Exception {
        Path dir=Path.of(args[0]),base=dir.resolve("source"),snapshot=dir.resolve("backup"),key=dir.resolve("keys/master.key");
        var source=fixture(base,-1,true);
        var out=new ByteArrayOutputStream();var err=new ByteArrayOutputStream();
        var prompts=new ArrayDeque<>(List.of(PASS,PASS,DBPASS));
        assertEquals(0,LocalH2RecoveryCommand.run(new String[]{"h2-backup",base.toString(),snapshot.toString(),"--db-user",USER},key,
                label->prompts.remove().toCharArray(),new PrintStream(out),new PrintStream(err)));
        stopSyntheticSource(source);
        Path scratch=Files.createDirectory(dir.resolve("scratch"));out.reset();err.reset();
        var input=new ArrayDeque<>(List.of(PASS,"fixture-reader-password"));
        assertEquals(2,LocalH2RecoveryCommand.run(new String[]{"h2-check",snapshot.toString(),scratch.toString(),"--db-user","fixture_reader"},key,
                label->input.remove().toCharArray(),new PrintStream(out),new PrintStream(err)));
        assertEquals("",out.toString());
        assertTrue(err.toString().contains("Private staging may remain"));
        assertFalse(err.toString().contains(dir.toString()));
        // Deliberately leave the synthetic indefinite handle to the child's
        // normal JVM shutdown, bounded by the parent; no unowned session is shut down.
    }
}
