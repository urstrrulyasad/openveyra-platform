package org.openveyra.collector;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.security.RecoveryManager;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.regex.Pattern;
import static org.junit.jupiter.api.Assertions.*;

class LocalConfigRecoveryTest {
    @TempDir Path dir;
    private static final String SECRET = "synthetic-config-phrase";
    private final ByteArrayOutputStream log = new ByteArrayOutputStream();

    private int run(String[] secrets, String... args) {
        log.reset();
        var output = new PrintStream(log);
        var chars = Arrays.stream(secrets).map(String::toCharArray).toList();
        var prompts = new ArrayDeque<>(chars);
        int result = LocalH2RecoveryCommand.run(args,dir.resolve("keys/master.key"),
                label -> prompts.isEmpty() ? fail("Unexpected prompt") : prompts.remove(), output,output);
        assertTrue(prompts.isEmpty());
        for (var value : chars) for (char c : value) assertEquals('\0',c);
        for (var secret : secrets) assertFalse(log.toString().contains(secret));
        assertFalse(log.toString().contains(dir.toString()));
        return result;
    }

    private String backup(String name, String... secrets) throws Exception {
        assertEquals(0,run(secrets,"config-backup",dir.resolve(name).toString(),dir.resolve("site.conf").toString(),
                dir.resolve(".openveyra-java-version").toString()), log.toString());
        var matcher = Pattern.compile("Snapshot ID: ([a-f0-9]{64})").matcher(log.toString());
        assertTrue(matcher.find());
        assertFalse(Files.exists(dir.resolve("keys/master.key")));
        assertFalse(RecoveryManager.verifySnapshot(dir.resolve(name)));
        return matcher.group(1);
    }

    @Test void authenticatedSelectionIsNotInterchangeableWithAnotherGoodSnapshot() throws Exception {
        Path policy = Files.writeString(dir.resolve("site.conf"),"banking=true");
        Files.writeString(dir.resolve(".openveyra-java-version"),"21");
        String first = backup("one",SECRET,SECRET);
        Files.writeString(policy,"banking=true\nretention=10");
        String second = backup("two",SECRET);
        assertNotEquals(first,second);
        String[] pass = {SECRET};
        String one = dir.resolve("one").toString();
        Path output = dir.resolve("offline");
        assertEquals(2,run(pass,"config-verify",one,second));
        assertEquals(2,run(pass,"config-restore",one,second,output.toString()));
        assertFalse(Files.exists(output));
        assertEquals(0,run(pass,"config-verify",one,first));
        assertEquals(0,run(pass,"config-restore",one,first,output.toString()));
        assertEquals("banking=true",Files.readString(output.resolve("site.conf")));
        assertEquals("21",Files.readString(output.resolve(".openveyra-java-version")));
        assertEquals("banking=true\nretention=10",Files.readString(policy));
        assertEquals(2,run(new String[0],"config-restore",one,first,output.toString()));
        assertEquals(2,run(new String[0],"config-restore",one,first,dir.resolve("one/inside").toString()));
    }

    @Test void rewrapDoesNotChangeTheBackupOrAllowAnUnauthenticatedRestore() throws Exception {
        Files.writeString(dir.resolve("site.conf"),"trusted");
        Files.writeString(dir.resolve(".openveyra-java-version"),"17");
        String id = backup("one",SECRET,SECRET);
        String one = dir.resolve("one").toString();
        String next = "new-synthetic-phrase";
        assertEquals(0,run(new String[]{SECRET,next,next},"config-change-passphrase"));
        assertEquals(2,run(new String[]{SECRET},"config-verify",one,id));
        assertEquals(0,run(new String[]{next},"config-verify",one,id));
        Files.writeString(dir.resolve("one/site.conf"),"unexpected");
        Path target = dir.resolve("restore");
        assertEquals(2,run(new String[]{next},"config-restore",one,id,target.toString()));
        assertFalse(Files.exists(target));
        Files.writeString(dir.resolve("one/site.conf"),"trusted");
        Files.delete(dir.resolve("one/SNAPSHOT.HMAC"));
        assertEquals(2,run(new String[]{next},"config-verify",one,id));
        assertEquals(2,run(new String[]{next},"config-restore",one,id,target.toString()));
        assertFalse(Files.exists(target));
    }

    @Test void unsafeArgumentsAndVerificationNeverProvisionAKey() throws Exception {
        Path signed = Files.createDirectory(dir.resolve("unknown"));
        String file = Files.writeString(dir.resolve("live.mv.db"),"never copy").toString();
        String destination = dir.resolve("backup").toString();
        assertEquals(2,run(new String[0],"config-backup",destination,file));
        String allowed = Files.writeString(dir.resolve("valid.json"),"{}").toString();
        assertEquals(2,run(new String[0],"config-backup",destination,allowed,allowed));
        assertEquals(2,run(new String[]{SECRET,"mismatch-password"},"config-backup",destination,allowed));
        assertEquals(2,run(new String[0],"config-verify",signed.toString(),"invalid"));
        assertEquals(2,run(new String[]{SECRET},"config-verify",signed.toString(),"0".repeat(64)));
        assertFalse(Files.exists(dir.resolve("keys/config.key")));
        assertFalse(Files.exists(dir.resolve("backup")));
    }
}
