package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

class DebUpdateLayoutTest {
    @TempDir Path tmp;
    private final String first = "V1__initial.sql";
    private final String second = "V2__index.sql";

    private DebUpdateLayout fixture(String engine, String... scripts) throws Exception {
        var path = tmp.resolve("collector.jar");
        try (var zip = new ZipOutputStream(Files.newOutputStream(path))) {
            if (engine != null) {
                zip.putNextEntry(new ZipEntry("BOOT-INF/lib/h2-2.4.240.jar"));
                zip.write(engine.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
            for (var script : scripts) {
                zip.putNextEntry(new ZipEntry("BOOT-INF/classes/db/migration-h2/" + script.split(":")[0]));
                zip.write(script.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
        }
        String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path)));
        return DebUpdateLayout.inspect(path, hash);
    }

    @Test void allowsOnlyUnchangedHistoryOrAppendsRegardlessOfZipOrder() throws Exception {
        var before = fixture("engine", first);
        var after = fixture("engine", second, first);
        assertTrue(after.extendsHistory(before));
        assertTrue(after.extendsHistory(fixture("engine", first, second)));
        assertFalse(before.extendsHistory(after));
        assertFalse(fixture("other", first).extendsHistory(before));
        assertFalse(fixture("engine", first + ":edited").extendsHistory(before));
        assertFalse(fixture("engine", "V1__renamed.sql").extendsHistory(before));
    }

    @Test void rejectsGapsAmbiguousVersionsAndUnsupportedLayout() throws Exception {
        assertNull(fixture(null, first));
        assertNull(fixture("engine"));
        assertNull(fixture("engine", second));
        assertNull(fixture("engine", first, "V1__fork.sql"));
        assertNull(fixture("engine", first, "R__unknown.sql"));
        assertNull(fixture("engine", first, "V2__large.sql:" + "x".repeat(1024 * 1024)));
    }

    @Test void checksSignedCollectorIdentityEvenForSameSchema() throws Exception {
        assertNotNull(fixture("engine", first));
        assertNull(DebUpdateLayout.inspect(tmp.resolve("collector.jar"), "0".repeat(64)));
        assertNull(DebUpdateLayout.inspect(tmp.resolve("collector.jar"), ""));
    }
}
