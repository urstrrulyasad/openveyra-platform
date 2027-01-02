package org.openveyra.collector;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.flywaydb.core.Flyway;
import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Actual local CLI actions with disposable authenticated synthetic backups only. */
class RecoveryReceiptTest {
    @TempDir Path temp;
    private static final String PASS = "synthetic-recovery-phrase";
    private static final String DB_PASS = "synthetic-database-phrase";
    private static final ObjectMapper JSON = new ObjectMapper();
    private final ByteArrayOutputStream stdout = new ByteArrayOutputStream(), stderr = new ByteArrayOutputStream();

    private JsonNode run(int code, List<String> secrets, String... args) throws Exception {
        stdout.reset(); stderr.reset();
        var values = secrets.stream().map(String::toCharArray).toList();
        var prompts = new ArrayDeque<>(values);
        assertEquals(code,LocalH2RecoveryCommand.run(args,temp.resolve("keys/master.key"),
                label -> prompts.isEmpty() ? fail("Unexpected credential prompt") : prompts.remove(),
                new PrintStream(stdout),new PrintStream(stderr)),stderr.toString());
        assertTrue(prompts.isEmpty());
        for (char[] value : values) assertArrayEquals(new char[value.length],value);
        for (String forbidden : List.of(PASS,DB_PASS,temp.toString(),"synthetic-private-configuration","fixture-user")) {
            assertFalse(stdout.toString().contains(forbidden));
            assertFalse(stderr.toString().contains(forbidden));
        }
        if (code != 0) { assertEquals("",stdout.toString()); return null; }
        assertEquals("",stderr.toString());
        var body = JSON.readTree(stdout.toString());
        assertEquals(5,body.size());
        assertEquals(1,body.path("schemaVersion").asInt());
        assertEquals("openveyra-recovery-receipt",body.path("kind").asText());
        assertTrue(stdout.size() <= 1024);
        return body;
    }

    private static String receipt(JsonNode body,String action,String selection,String id) {
        assertEquals(action,body.path("action").asText());
        assertEquals(selection,body.path("selection").asText());
        if ("UNPINNED".equals(selection)) { assertTrue(body.get("snapshotId").isNull()); return null; }
        String actual=body.path("snapshotId").asText();
        assertTrue(actual.matches("[a-f0-9]{64}"));
        if (id!=null) assertEquals(id,actual);
        return actual;
    }

    @Test void h2ReceiptsRepresentExactVerifiedSelectionAndOnlySuccessfulOfflineOperations() throws Exception {
        Path db=temp.resolve("database");
        var ds=new JdbcDataSource(); ds.setURL("jdbc:h2:file:"+db+";AUTO_SERVER=FALSE");
        ds.setUser("fixture-user"); ds.setPassword(DB_PASS);
        Flyway.configure().dataSource(ds).locations("classpath:db/migration-h2").load().migrate();
        Path snapshot=temp.resolve("backup"),scratch=Files.createDirectory(temp.resolve("scratch"));
        String snap=snapshot.toString(),s=scratch.toString();
        String id=receipt(run(0,List.of(PASS,PASS,DB_PASS),"h2-backup",db.toString(),snap,"--db-user","fixture-user","--json"),
                "H2_BACKUP","CREATED",null);
        receipt(run(0,List.of(PASS),"h2-verify",snap,"--json"),"H2_VERIFY","UNPINNED",null);
        receipt(run(0,List.of(PASS),"h2-verify",snap,"--snapshot-id",id,"--json"),"H2_VERIFY","PINNED",id);
        receipt(run(0,List.of(PASS,DB_PASS),"h2-check",snap,s,"--snapshot-id",id,"--db-user","fixture-user","--json"),
                "H2_CHECK","PINNED",id);
        try(var entries=Files.list(scratch)) { assertEquals(0,entries.count()); }
        for (String action : List.of("h2-restore","h2-upgrade-copy")) {
            Path destination=temp.resolve(action);
            receipt(run(0,List.of(PASS,DB_PASS),action,snap,destination.toString(),"openveyra",
                            "--snapshot-id",id,"--db-user","fixture-user","--json"),
                    action.equals("h2-restore")?"H2_RESTORE":"H2_UPGRADE_COPY","PINNED",id);
            assertTrue(Files.isRegularFile(destination.resolve("openveyra.mv.db")));
            run(2,List.of(),action,snap,destination.toString(),"openveyra","--snapshot-id",id,"--json");
        }
        String wrong = id.charAt(0)=='0' ? "1"+id.substring(1) : "0"+id.substring(1);
        run(2,List.of(PASS),"h2-verify",snap,"--snapshot-id",wrong,"--json");
        run(2,List.of(PASS,DB_PASS),"h2-check",snap,s,"--snapshot-id",wrong,"--db-user","fixture-user","--json");
        assertTrue(Files.isRegularFile(temp.resolve("database.mv.db")));
        run(2,List.of(),"h2-verify",snap,"--json","--json");
        run(2,List.of(),"change-passphrase","--json");
    }

    @Test void configurationReceiptsArePinnedAndNeverExposeOrApplyConfiguration() throws Exception {
        Path source=Files.writeString(temp.resolve("site.conf"),"synthetic-private-configuration");
        String snap=temp.resolve("config-backup").toString();
        String id=receipt(run(0,List.of(PASS,PASS),"config-backup",snap,source.toString(),"--json"),
                "CONFIG_BACKUP","CREATED",null);
        receipt(run(0,List.of(PASS),"config-verify",snap,id,"--json"),"CONFIG_VERIFY","PINNED",id);
        Path restored=temp.resolve("review-copy");
        receipt(run(0,List.of(PASS),"config-restore",snap,id,restored.toString(),"--json"),"CONFIG_RESTORE","PINNED",id);
        assertEquals("synthetic-private-configuration",Files.readString(restored.resolve("site.conf")));
        assertEquals("synthetic-private-configuration",Files.readString(source));
        String wrong=id.charAt(0)=='0'?"1"+id.substring(1):"0"+id.substring(1);
        run(2,List.of(PASS),"config-verify",snap,wrong,"--json");
        run(2,List.of(PASS),"config-restore",snap,wrong,temp.resolve("refused").toString(),"--json");
        assertFalse(Files.exists(temp.resolve("refused")));
        run(2,List.of(),"config-verify",snap,id,"--json","--json");
        run(2,List.of(),"config-change-passphrase","--json");
    }
}
