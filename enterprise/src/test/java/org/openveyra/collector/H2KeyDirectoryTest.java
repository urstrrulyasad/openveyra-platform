package org.openveyra.collector;

import org.flywaydb.core.Flyway;
import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayDeque;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

@EnabledOnOs(OS.LINUX)
class H2KeyDirectoryTest {
    @TempDir Path tmp;
    private final ByteArrayOutputStream messages = new ByteArrayOutputStream();
    private final PrintStream out = new PrintStream(messages);
    private static final String FIRST = "fixture-passphrase-one";
    private static final String SECOND = "fixture-passphrase-two";

    private Path privateDir(String name) throws Exception {
        return Files.createDirectory(tmp.resolve(name),PosixFilePermissions.asFileAttribute(
                PosixFilePermissions.fromString("rwx------")));
    }

    private int run(Path homeKey, String[] args, String... answers) {
        var queue = new ArrayDeque<>(List.of(answers));
        return LocalH2RecoveryCommand.run(args,homeKey, label -> {
            assertFalse(queue.isEmpty(),"Unexpected secret prompt");
            return queue.remove().toCharArray();
        },out,out);
    }

    @Test void stoppedDbNeedsNoHomeAndNoImplicitKeyFallback() throws Exception {
        assumeTrue((int)Files.getAttribute(Path.of("/proc/self"),"unix:uid") != 0);
        Path noHome = Files.writeString(tmp.resolve("not-a-directory"), "sentinel");
        Path defaultKey = noHome.resolve(".openveyra/recovery/master.key");
        Path live = privateDir("live").resolve("openveyra");
        Path keys = privateDir("private keys");
        String dir = keys.toString(), snapshot = tmp.resolve("snapshot").toString();
        var source = new JdbcDataSource();
        source.setURL("jdbc:h2:file:" + live + ";AUTO_SERVER=FALSE");
        source.setUser("sa");
        source.setPassword("");
        Flyway.configure().dataSource(source).locations("classpath:db/migration-h2").load().migrate();
        assertEquals(0, run(defaultKey,new String[]{"h2-backup", live.toString(), snapshot, "--key-dir",dir},
                FIRST,FIRST,""),messages.toString());
        Path key = keys.resolve("openveyra-h2.key");
        assertEquals("rw-------",PosixFilePermissions.toString(Files.getPosixFilePermissions(key)));
        String id = messages.toString().lines().filter(s -> s.startsWith("Snapshot ID: "))
                .findFirst().orElseThrow().substring("Snapshot ID: ".length());
        String[] verify = {"h2-verify",snapshot,"--snapshot-id",id,"--key-dir",dir};
        assertEquals(0,run(defaultKey,verify,FIRST));
        assertEquals(2,run(key,new String[]{"h2-verify",snapshot,"--key-dir",privateDir("absent").toString()}));
        assertFalse(Files.exists(tmp.resolve("absent/openveyra-h2.key")));
        assertEquals(0,run(defaultKey,new String[]{"change-passphrase","--key-dir",dir},FIRST,SECOND,SECOND));
        assertEquals(2,run(defaultKey,verify,FIRST));
        assertEquals(0,run(defaultKey,verify,SECOND));
        assertEquals(0,run(defaultKey,new String[]{"h2-check",snapshot,privateDir("check").toString(),
                "--key-dir",dir,"--snapshot-id",id},SECOND,""));
        for (String action : List.of("h2-restore","h2-upgrade-copy")) {
            Path target = tmp.resolve(action);
            assertEquals(0,run(defaultKey,new String[]{action,snapshot,target.toString(),"copy","--key-dir",dir,
                    "--db-user","sa","--snapshot-id",id},SECOND,""),messages.toString());
            assertTrue(Files.isRegularFile(target.resolve("copy.mv.db")));
        }
        assertEquals("sentinel",Files.readString(noHome));
        assertFalse(messages.toString().contains(FIRST));
        assertFalse(messages.toString().contains(SECOND));
        assertFalse(messages.toString().contains(dir));
    }

    @Test void requireExplicitOwnedSlotAndSeparateRecoveryPathsBeforePrompt() throws Exception {
        Path key = tmp.resolve("default.key");
        Path dir = privateDir("keys");
        Path file = Files.writeString(dir.resolve("openveyra-h2.key"),"not an actual key");
        Files.setPosixFilePermissions(file,PosixFilePermissions.fromString("rw-------"));
        String snapshot = tmp.resolve("snapshot").toString();
        Path link = Files.createSymbolicLink(tmp.resolve("redirect"),dir);
        for (String bad : List.of("","relative",link.toString(),tmp.resolve("other/../keys").toString(),
                tmp.resolve("nonexistent").toString())) {
            assertEquals(2,run(key,new String[]{"h2-verify",snapshot,"--key-dir",bad}));
        }
        String raw = dir.toString();
        assertEquals(2,run(key,new String[]{"h2-verify",raw,"--key-dir",raw}));
        assertEquals(2,run(key,new String[]{"h2-restore",snapshot,dir.resolve("db").toString(),"copy","--key-dir",raw}));
        assertEquals(2,run(key,new String[]{"h2-verify",snapshot,"--key-dir",raw,"--key-dir",raw}));
        assertEquals(2,run(key,new String[]{"change-passphrase","--snapshot-id","a".repeat(64)}));
        Files.setPosixFilePermissions(dir,PosixFilePermissions.fromString("rwxr-x---"));
        assertEquals(2,run(key,new String[]{"change-passphrase","--key-dir",raw}));
        Files.setPosixFilePermissions(dir,PosixFilePermissions.fromString("rwx------"));
        Files.createLink(tmp.resolve("copy"),file);
        assertEquals(2,run(key,new String[]{"change-passphrase","--key-dir",raw}));
        assertFalse(messages.toString().contains(raw));
        assertFalse(Files.exists(key));
    }
}
