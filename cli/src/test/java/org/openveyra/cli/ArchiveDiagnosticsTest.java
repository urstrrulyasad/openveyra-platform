package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import static org.junit.jupiter.api.Assertions.*;

class ArchiveDiagnosticsTest {
    @TempDir Path temp;

    private static void entry(ZipOutputStream zip, String name, byte[] bytes) throws Exception {
        zip.putNextEntry(new ZipEntry(name)); zip.write(bytes); zip.closeEntry();
    }

    private static byte[] header(int major, int minor) {
        return new byte[] {(byte)0xca,(byte)0xfe,(byte)0xba,(byte)0xbe,
                (byte)(minor >> 8),(byte)minor,(byte)(major >> 8),(byte)major};
    }

    @Test void classHeadersAndDependencyConflictsAreDerivedFromNestedArchiveBytes() throws Exception {
        ByteArrayOutputStream lib = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(lib)) {
            entry(zip, "META-INF/maven/example/lib/pom.properties",
                    "groupId=example\nartifactId=lib\nversion=2.0\n".getBytes(StandardCharsets.US_ASCII));
            entry(zip, "Lib.class", header(65, 0));
        }
        Path file = temp.resolve("nested.jar");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(file))) {
            entry(zip, "META-INF/maven/example/lib/pom.properties",
                    "groupId=example\nartifactId=lib\nversion=1.0\n".getBytes(StandardCharsets.US_ASCII));
            entry(zip, "Root.class", header(52, 0));
            entry(zip, "Preview.class", header(61, 65535));
            entry(zip, "META-INF/versions/25/Versioned.class", header(69, 0));
            entry(zip, "module-info.class", header(53, 0));
            entry(zip, "Broken.class", new byte[]{1,2,3});
            entry(zip, "BOOT-INF/lib/lib.jar", lib.toByteArray());
        }
        var bom = SbomScanner.scanJar(file);
        var deps = ArchiveDiagnostics.dependencies(bom);
        assertEquals(2, deps.knownCoordinates());
        assertEquals(1, deps.conflicts());
        assertEquals(List.of("example:lib"), deps.conflictCoordinates());
        var migration = ArchiveDiagnostics.migration(bom, 17);
        assertEquals(3, migration.baseHeaders());
        assertEquals(1, migration.newerHeaders());
        assertEquals(1, migration.previewHeaders());
        assertEquals(2, migration.versionedOrModuleHeaders());
        assertEquals(1, migration.invalidHeaders());
        assertEquals("newer-base-class-headers", migration.outcome());
        assertEquals("manual-review-required", ArchiveDiagnostics.migration(bom, 25).outcome());
        var stdout = new ByteArrayOutputStream();
        var out = new PrintStream(stdout);
        assertEquals(3, OpenVeyraCli.run(new String[]{"scan","--file",file.toString(),"--target-jdk","17","--json"}, out, out));
        assertTrue(stdout.toString().contains("\"versionConflictCount\":1"));
        assertTrue(stdout.toString().contains("\"newerHeaders\":1"));
        assertTrue(stdout.toString().contains("\"compatibilityCertified\":false"));
        assertEquals(2, OpenVeyraCli.run(new String[]{"scan","--file",file.toString(),"--target-jdk","25"}, out, out));
        assertEquals(2, OpenVeyraCli.run(new String[]{"scan","--file",file.toString(),"--target-jdk","99"}, out, out));
    }

    @Test void cleanHeaderScreenNeverClaimsCompatibilityCertification() throws Exception {
        Path file = temp.resolve("headers.jar");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(file))) {
            entry(zip, "META-INF/maven/example/app/pom.properties",
                    "groupId=example\nartifactId=app\nversion=1.0\n".getBytes(StandardCharsets.US_ASCII));
            entry(zip, "App.class", header(52, 0));
        }
        assertEquals("base-class-headers-within-target", ArchiveDiagnostics.migration(SbomScanner.scanJar(file), 8).outcome());
        var bytes = new ByteArrayOutputStream();
        var out = new PrintStream(bytes);
        assertEquals(0, OpenVeyraCli.run(new String[]{"scan","--file",file.toString(),"--target-jdk","8","--json"}, out, out));
        assertTrue(bytes.toString().contains("\"compatibilityCertified\":false"));
        assertTrue(bytes.toString().contains("\"vulnerabilitiesEvaluated\":false"));
    }
}
