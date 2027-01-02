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

    static Path collector(Path path, String engine, java.util.List<String> scripts, String application) throws Exception {
        try (var zip = new ZipOutputStream(Files.newOutputStream(path))) {
            zip.putNextEntry(new ZipEntry("BOOT-INF/lib/h2-2.4.240.jar"));
            zip.write(engine.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            for (String script : scripts) {
                zip.putNextEntry(new ZipEntry("BOOT-INF/classes/db/migration-h2/" + script.split(":")[0]));
                zip.write(script.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
            zip.putNextEntry(new ZipEntry("BOOT-INF/classes/application-fixture.txt"));
            zip.write(application.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        return path;
    }

    static String digest(Path jar) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(jar)));
    }

    @Test void interruptedCandidateRequiresExactFullLayoutNotJustAnAppendCompatibleHistory() throws Exception {
        var prior = collector(tmp.resolve("prior.jar"),"engine",java.util.List.of(first,second),"prior application");
        String priorHash=digest(prior);
        var sameLayout = collector(tmp.resolve("same.jar"),"engine",java.util.List.of(second,first),"new application");
        String candidateHash=digest(sameLayout);
        var candidate=DebUpdateLayout.inspect(sameLayout,candidateHash);
        assertNotEquals(priorHash,candidateHash);
        assertThrows(DebUpdateLayout.SchemaUnconfirmed.class,() ->
                DebUpdateLayout.requireUnchangedSchema(priorHash,candidateHash,null,candidate));
        assertDoesNotThrow(() -> DebUpdateLayout.requireUnchangedSchema(priorHash,candidateHash,prior,candidate));
        assertDoesNotThrow(() -> DebUpdateLayout.requireUnchangedSchema(candidateHash,candidateHash,null,candidate));
        // A supplied JAR must authenticate even when identical digests would
        // otherwise suffice.
        assertThrows(DebUpdateLayout.SchemaUnconfirmed.class,() ->
                DebUpdateLayout.requireUnchangedSchema(candidateHash,candidateHash,prior,candidate));
        assertThrows(DebUpdateLayout.SchemaUnconfirmed.class,() ->
                DebUpdateLayout.requireUnchangedSchema(priorHash,candidateHash,sameLayout,candidate));

        for (var altered : java.util.List.of(
                java.util.List.of(first), // removed migration
                java.util.List.of(first,second,"V3__added.sql"), // appended migration
                java.util.List.of("V1__index.sql","V2__initial.sql"), // reordered identifiers
                java.util.List.of(first + ":edited",second))) {
            var jar=collector(tmp.resolve("altered.jar"),"engine",altered,"new application");
            String hash=digest(jar);
            assertThrows(DebUpdateLayout.SchemaUnconfirmed.class,() ->
                    DebUpdateLayout.requireUnchangedSchema(priorHash,hash,prior,DebUpdateLayout.inspect(jar,hash)));
        }
        var differentEngine=collector(tmp.resolve("engine.jar"),"new engine",java.util.List.of(first,second),"new application");
        String hash=digest(differentEngine);
        assertThrows(DebUpdateLayout.SchemaUnconfirmed.class,() ->
                DebUpdateLayout.requireUnchangedSchema(priorHash,hash,prior,DebUpdateLayout.inspect(differentEngine,hash)));
        Files.writeString(prior,"tampered");
        assertThrows(DebUpdateLayout.SchemaUnconfirmed.class,() ->
                DebUpdateLayout.requireUnchangedSchema(priorHash,candidateHash,prior,candidate));
    }

    @Test void optionalPriorCollectorOnlyAppliesToInterruptedCandidateRecovery() throws Exception {
        Path archive=tmp.toAbsolutePath().resolve("prior.jar");
        String[] base={"update","recover-deb","21","candidate","prior","key","fixture","state","--confirm-offline"};
        assertTrue(DebUpdateCommand.validMutationArguments(base));
        String[] with=java.util.Arrays.copyOf(base,11);
        with[9]="--prior-collector"; with[10]=archive.toString();
        assertTrue(DebUpdateCommand.validMutationArguments(with));
        assertDoesNotThrow(() -> DebUpdateCommand.requirePriorCollectorApplicable(archive,
                DebUpdateCommand.RestorationObservation.VERIFIED_CANDIDATE));
        for (var observation : DebUpdateCommand.RestorationObservation.values()) {
            if (observation != DebUpdateCommand.RestorationObservation.VERIFIED_CANDIDATE)
                assertThrows(SecurityException.class,() -> DebUpdateCommand.requirePriorCollectorApplicable(archive,observation));
            assertDoesNotThrow(() -> DebUpdateCommand.requirePriorCollectorApplicable(null,observation));
        }
        assertThrows(SecurityException.class,() -> DebUpdateCommand.requirePriorCollectorApplicable(archive,null));
        var output=new java.io.ByteArrayOutputStream();
        var out=new java.io.PrintStream(output);
        // Real CLI dispatch for invalid combinations only. None may reach a
        // protected-path, root-account or native package query.
        for (String[] invalid : java.util.List.of(
                new String[]{"update","activate-deb","21","candidate","prior","key","fixture","state","--confirm-offline","--prior-collector",archive.toString()},
                new String[]{"update","recover-deb","21","candidate","prior","key","fixture","state","--confirm-offline","--prior-collector","relative.jar"},
                new String[]{"update","recover-deb","21","candidate","prior","key","fixture","state","--confirm-offline","--prior-collector"},
                new String[]{"update","recover-deb","21","candidate","prior","key","fixture","state","--confirm-offline","--prior-collector",archive.toString(),"--prior-collector",archive.toString()})) {
            assertFalse(DebUpdateCommand.validMutationArguments(invalid));
            output.reset();
            assertEquals(2,OpenVeyraCli.run(invalid,out,out));
            assertTrue(output.toString().contains("Expected explicit Linux offline package maintenance arguments"));
        }
        output.reset();
        assertEquals(0,OpenVeyraCli.run(new String[]{"--help"},out,out));
        assertTrue(output.toString().contains("--prior-collector <absolute-protected-jar>"));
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
