package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

class OfflineOsvScannerTest {
    @TempDir Path temp;
    private static final String PKG = "\"package\":{\"ecosystem\":\"Maven\",\"name\":\"org.example:lib\"}";

    private SbomScanner.Bom bom(String version) {
        return new SbomScanner.Bom(List.of(new SbomScanner.Component(
                "pkg:maven/org.example/lib@" + version, "library", "org.example", "lib", version, null)),
                Map.of(), List.of());
    }

    private OfflineOsvScanner.Result scan(String version, String doc) throws Exception {
        Path file = Files.writeString(temp.resolve("osv.json"), doc);
        return OfflineOsvScanner.scan(bom(version), file);
    }

    private static String advisory(String id, String body) {
        return "{\"id\":\"" + id + "\",\"affected\":[{" + PKG + "," + body + "}]}";
    }
    private static String ranges(String type, String events) {
        return "\"ranges\":[{\"type\":\"" + type + "\",\"events\":[" + events + "]}]";
    }

    @Test void excludesFixedAndIncludesIntroducedWithReintroducedUnsortedRanges() throws Exception {
        String doc = advisory("OSV-TEST", ranges("ECOSYSTEM",
                "{\"fixed\":\"3.0\"},{\"introduced\":\"1.0\"},{\"introduced\":\"2.5\"},{\"fixed\":\"2.0\"}"));
        assertEquals(1, scan("1.0", doc).findings().size());
        assertEquals(0, scan("2.0", doc).findings().size());
        assertEquals(0, scan("2.4.9", doc).findings().size());
        assertEquals(1, scan("2.5", doc).findings().size());
        assertEquals(0, scan("3.0", doc).findings().size());
        assertTrue(scan("3.0", doc).coverageComplete());
    }

    @Test void exactVersionsAreUnionedWithRangesAndWithdrawnIgnored() throws Exception {
        String doc = "[" + advisory("OSV-EXACT", "\"versions\":[\"5.0\"]," + ranges("ECOSYSTEM",
                "{\"introduced\":\"0\"},{\"fixed\":\"2.0\"}")) + ","
                + "{\"id\":\"OSV-WITHDRAWN\",\"withdrawn\":\"2025-01-01T00:00:00Z\",\"affected\":[{" + PKG
                + ",\"versions\":[\"5.0\"]}]}]";
        var result = scan("5.0", doc);
        assertEquals(List.of("pkg:maven/org.example/lib@5.0 -> OSV-EXACT"), result.findings());
        assertEquals(1, result.advisoryCount());
    }

    @Test void inclusiveLastAffectedAndMultipleExclusiveLimits() throws Exception {
        String last = advisory("OSV-LAST", ranges("ECOSYSTEM",
                "{\"introduced\":\"0\"},{\"last_affected\":\"1.2.3\"}"));
        assertEquals(1, scan("1.2.3", last).findings().size());
        assertEquals(0, scan("1.2.4", last).findings().size());
        String limits = advisory("OSV-LIMIT", ranges("ECOSYSTEM",
                "{\"introduced\":\"0\"},{\"limit\":\"1.0\"},{\"limit\":\"2.0\"}"));
        assertEquals(1, scan("1.5", limits).findings().size());
        assertEquals(0, scan("2.0", limits).findings().size());
        String unlimited = advisory("OSV-LIMIT", ranges("SEMVER",
                "{\"introduced\":\"0\"},{\"limit\":\"*\"}"));
        assertEquals(1, scan("9.9.9", unlimited).findings().size());
    }

    @Test void semverPrereleaseAndBuildMetadataAndMavenQualifierRules() throws Exception {
        String sem = advisory("OSV-SEM", ranges("SEMVER",
                "{\"introduced\":\"1.0.0-alpha.2\"},{\"fixed\":\"1.0.0\"}"));
        assertEquals(1, scan("1.0.0-alpha.10+build.7", sem).findings().size());
        assertEquals(0, scan("1.0.0+build.7", sem).findings().size());
        assertFalse(scan("1.0.0-alpha.01", sem).coverageComplete());
        assertTrue(OsvVersionOrder.maven("1.0-RC10", "1.0") < 0);
        assertTrue(OsvVersionOrder.maven("1.0-RC10", "1.0-RC2") > 0);
        assertEquals(0, OsvVersionOrder.maven("1.0-Final", "1"));
        assertTrue(OsvVersionOrder.maven("1.0-sp1", "1.0") > 0);
        assertTrue(OsvVersionOrder.maven("12345678901234567890.1", "12345678901234567889.9") > 0);
    }

    @Test void unsupportedOrMalformedMatchingRangesNeverLookClean() throws Exception {
        for (String body : List.of(
                ranges("GIT", "{\"introduced\":\"0\"},{\"fixed\":\"123abc\"}"),
                ranges("ECOSYSTEM", "{\"introduced\":\"0\"},{\"fixed\":\"1.0-custom\"}"),
                ranges("SEMVER", "{\"introduced\":\"0\",\"fixed\":\"2.0.0\"}"),
                ranges("SEMVER", "{\"fixed\":\"2.0.0\"}"),
                ranges("SEMVER", "{\"introduced\":\"0\"},{\"fixed\":\"2.0.0\"},{\"last_affected\":\"3.0.0\"}"))) {
            var result = scan("1.0.0", advisory("OSV-REVIEW", body));
            assertEquals(1, result.requiresReview().size());
            assertFalse(result.coverageComplete());
        }
        assertFalse(scan("1.0-redhat-001", advisory("OSV-REVIEW",
                ranges("ECOSYSTEM", "{\"introduced\":\"0\"},{\"fixed\":\"2.0\"}"))).coverageComplete());
        assertTrue(scan("1.0-redhat-001", advisory("OSV-EXACT",
                "\"versions\":[\"1.0-redhat-001\"]")).coverageComplete());
    }

    @Test void packageCoordinatesExactAndLegacyMapCompatible() throws Exception {
        String other = advisory("OSV-NOMATCH", "\"versions\":[\"1.0\"]")
                .replace("org.example:lib", "org.example:library");
        assertEquals(0, scan("1.0", "{\"vulns\":[" + other + "]}").findings().size());
        var legacy = scan("1.0", "{\"pkg:maven/org.example/lib@1.0\":\"GHSA-test-0001\"}");
        assertEquals("legacy-exact-map", legacy.format());
        assertEquals(1, legacy.findings().size());
        assertFalse(scan("1.0", "[]").coverageComplete());
    }

    @Test void rejectsAmbiguousMalformedAndOversizedInput() throws Exception {
        for (String doc : List.of(
                "{\"id\":\"X\",\"id\":\"Y\",\"affected\":[]}",
                advisory("X", "\"versions\":[\"1.0\"]") + " trailing",
                "{\"id\":\"X\",\"affected\":null}",
                "{\"pkg:maven/org.example/lib@1.0\":1}",
                "{\"id\":\"X\",\"affected\":[],\"extra\":" + "[".repeat(36) + "0" + "]".repeat(36) + "}",
                "[" + advisory("X", "\"versions\":[\"1.0\"]") + "," + advisory("X", "\"versions\":[\"2.0\"]") + "]")) {
            assertThrows(IOException.class, () -> scan("1.0", doc));
        }
        assertThrows(IOException.class, () -> scan("1.0", " ".repeat(BoundedJson.MAX_BYTES + 1)));
        Path invalid = Files.write(temp.resolve("invalid.json"), new byte[]{(byte)0xc3, (byte)0x28});
        assertThrows(IOException.class, () -> OfflineOsvScanner.scan(bom("1.0"), invalid));
    }

    @Test void cliExitCodesDistinguishFindingsReviewAndInventoryOnly() throws Exception {
        Path jar = temp.resolve("lib.jar");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(jar))) {
            zip.putNextEntry(new ZipEntry("META-INF/maven/org.example/lib/pom.properties"));
            zip.write("groupId=org.example\nartifactId=lib\nversion=1.0.0\n".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        Path db = Files.writeString(temp.resolve("cli.json"), advisory("OSV-CLI",
                ranges("SEMVER", "{\"introduced\":\"0\"},{\"fixed\":\"2.0.0\"}")));
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        PrintStream output = new PrintStream(bytes, true, StandardCharsets.UTF_8);
        String[] command = {"scan", "--file", jar.toString(), "--osv-db", db.toString(), "--json"};
        assertEquals(3, OpenVeyraCli.run(command, output, output));
        assertTrue(bytes.toString(StandardCharsets.UTF_8).contains("\"findingsCount\":1"));
        Files.writeString(db, advisory("OSV-CLI", ranges("GIT", "{\"introduced\":\"0\"}")));
        bytes.reset();
        assertEquals(2, OpenVeyraCli.run(command, output, output));
        assertTrue(bytes.toString(StandardCharsets.UTF_8).contains("\"requiresReviewCount\":1"));
        assertEquals(0, OpenVeyraCli.run(new String[]{"scan", "--file", jar.toString(), "--json"}, output, output));
        assertEquals(2, OpenVeyraCli.run(new String[]{"scan", "--file", jar.toString(), "--osv-db"}, output, output));
        Path opaque = temp.resolve("opaque.jar");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(opaque))) {
            zip.putNextEntry(new ZipEntry("opaque.txt")); zip.write(1); zip.closeEntry();
        }
        assertEquals(1, SbomScanner.scanJar(opaque).warnings().size());
        assertEquals(2, OpenVeyraCli.run(new String[]{"scan", "--file", opaque.toString(), "--osv-db", db.toString()}, output, output));
    }
}
