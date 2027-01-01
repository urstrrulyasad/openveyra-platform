package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

class AdvisoryReviewTest {
    @TempDir Path temp;
    private static final LocalDate TODAY = LocalDate.of(2026, 12, 1);
    private static final String REF = "pkg:maven/org.example/lib@1.0";
    private static String annotation(String id, String date) {
        return "{\"advisory\":\"" + id + "\",\"component\":\"org.example:lib\",\"version\":\"1.0\","
                + "\"decision\":\"false_positive\",\"reason\":\"Operator says \\\"reviewed\\\"\",\"expires\":\"" + date + "\"}";
    }
    private static OfflineOsvScanner.Result findings() {
        return new OfflineOsvScanner.Result("osv", 4, 1, 0,
                List.of(REF + " -> EXPIRED", REF + " -> ACTIVE", REF + " -> LAST-DAY", REF + " -> UNREVIEWED"),
                List.of(REF + " -> RANGE (unsupported or ambiguous affected range)"));
    }
    private Path write(String doc) throws IOException { return Files.writeString(temp.resolve("reviews.json"), doc); }
    @SuppressWarnings("unchecked")
    private Map<String, Object> parsed(String report) throws IOException {
        return (Map<String, Object>) BoundedJson.readRuntimeInventory(Files.writeString(temp.resolve("report.json"), report));
    }

    @Test void expiryInclusiveUtcAndWindowBoundariesWithNoSuppression() throws Exception {
        Path reviews = write("[" + String.join(",", annotation("EXPIRED", "2026-11-30"),
                annotation("ACTIVE", "2027-01-01"), annotation("LAST-DAY", "2026-12-01"),
                annotation("RANGE", "2026-12-31"), annotation("OLD", "2026-11-01")) + "]");
        var result = findings();
        String report = AdvisoryReview.report(result, reviews, TODAY);
        var json = parsed(report);
        assertEquals(1L, json.get("expiredCount")); assertEquals(2L, json.get("expiringCount"));
        assertEquals(1L, json.get("activeCount")); assertEquals(1L, json.get("unmatchedReviewCount"));
        assertEquals(false, json.get("advisoryAuthenticityVerified"));
        assertEquals(false, json.get("reviewAuthenticityVerified"));
        var items = (List<?>) json.get("statusItems");
        assertEquals(5, items.size());
        for (Object row : items) assertEquals("under_investigation", ((Map<?, ?>)row).get("vexStatus"));
        assertEquals("active", ((Map<?, ?>)items.get(0)).get("reviewStatus"));
        assertEquals("Operator says \"reviewed\"", ((Map<?, ?>)items.get(0)).get("reviewReason"));
        assertTrue(report.contains("\"matchEvidence\":\"range-review\""));
        assertEquals(4, result.findings().size()); assertEquals(1, result.requiresReview().size());
        assertEquals(report, AdvisoryReview.report(result, reviews, TODAY));
        assertEquals(2L, parsed(AdvisoryReview.report(result, reviews, TODAY.plusDays(1))).get("expiredCount"));
        assertEquals(0L, parsed(AdvisoryReview.report(result, reviews, TODAY.plusDays(1))).get("activeCount"));
    }

    @Test void rejectsInvalidDuplicateAndUnsupportedReviewRecords() throws Exception {
        String valid = annotation("OSV-A", "2027-01-01");
        for (String doc : List.of("{}", "[null]", "[" + valid + "," + valid + "]",
                "[" + valid.replace("false_positive", "not_affected") + "]",
                "[" + valid.replace("2027-01-01", "2027-02-30") + "]",
                "[" + valid.replace("org.example:lib", "other/format") + "]",
                "[" + valid.replace("\"reason\":", "\"unknown\":") + "]",
                "[" + valid.replace("Operator says", "\\u001bOperator says") + "]")) {
            assertThrows(IOException.class, () -> AdvisoryReview.report(findings(), write(doc), TODAY));
        }
        var json = parsed(AdvisoryReview.report(findings(), null, TODAY));
        assertEquals(false, json.get("reviewFileLoaded"));
        assertEquals(5, ((List<?>)json.get("statusItems")).size());
    }

    @Test void cliReviewRetainsFindingsAndRejectsMisuse() throws Exception {
        Path jar = temp.resolve("lib.jar");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(jar))) {
            zip.putNextEntry(new ZipEntry("META-INF/maven/org.example/lib/pom.properties"));
            zip.write("groupId=org.example\nartifactId=lib\nversion=1.0\n".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        Path feed = Files.writeString(temp.resolve("feed.json"), "{\"pkg:maven/org.example/lib@1.0\":\"OSV-A\"}");
        Path reviews = write("[" + annotation("OSV-A", "9999-12-31") + "]");
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8);
        String[] args = {"scan", "--file", jar.toString(), "--osv-db", feed.toString(),
                "--reviews", reviews.toString(), "--json"};
        assertEquals(3, OpenVeyraCli.run(args, out, out));
        Map<?, ?> scan = (Map<?, ?>) parsed(bytes.toString(StandardCharsets.UTF_8)).get("vulnerabilityScan");
        assertEquals(1L, scan.get("findingsCount"));
        Map<?, ?> r = (Map<?, ?>) scan.get("advisoryReview");
        assertEquals(1L, r.get("activeCount"));
        assertEquals(3, OpenVeyraCli.run(args, out, out));
        assertEquals(2, OpenVeyraCli.run(new String[]{"scan", "--file", jar.toString(), "--reviews", reviews.toString()}, out, out));
        assertEquals(2, OpenVeyraCli.run(new String[]{"scan", "--file", jar.toString(), "--osv-db", feed.toString(), "--reviews"}, out, out));
        Files.writeString(reviews, "{}");
        bytes.reset();
        ByteArrayOutputStream errorBytes = new ByteArrayOutputStream();
        assertEquals(3, OpenVeyraCli.run(args, out, new PrintStream(errorBytes)));
        scan = (Map<?, ?>) parsed(bytes.toString(StandardCharsets.UTF_8)).get("vulnerabilityScan");
        assertEquals(1L, scan.get("findingsCount"));
        assertEquals(true, scan.get("reviewInputInvalid"));
        assertTrue(errorBytes.toString(StandardCharsets.UTF_8).contains("annotations refused"));
    }
}
