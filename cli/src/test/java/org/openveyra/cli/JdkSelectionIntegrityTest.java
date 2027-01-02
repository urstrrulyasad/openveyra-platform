package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.*;

/** Synthetic release files and launcher bytes only. No selected program is executed. */
class JdkSelectionIntegrityTest {
    @TempDir Path temp;

    private Path fixture(String name,String version) throws Exception {
        Path jdk = Files.createDirectories(temp.resolve("jdks").resolve(name));
        Files.writeString(jdk.resolve("release"),"JAVA_VERSION=\"" + version + "\"\n");
        Files.createDirectories(jdk.resolve("bin"));
        String executable = System.getProperty("os.name").startsWith("Windows") ? "java.exe" : "java";
        return Files.writeString(jdk.resolve("bin").resolve(executable),"not an executable; synthetic bytes only");
    }

    private static String sha(Path path) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path)));
    }

    @Test void verifiesOnlyTheUniquelyResolvedLauncherWithoutAlteringSelection() throws Exception {
        Path project = Files.createDirectories(temp.resolve("project"));
        Path bin = fixture("jdk17","17.0.10");
        var manager = new JdkManager(temp.resolve("state"));
        manager.pinProject(project,"17");
        var roots = List.of(temp.resolve("jdks"));
        String digest = sha(bin);
        var match = manager.verifySelection(project,roots,digest);
        assertEquals(new JdkManager.SelectionIntegrity("PROJECT_PIN","17","UNIQUE",1,"17.0.10",17,"MATCH"),match);
        assertEquals("MISMATCH",manager.verifySelection(project,roots,"0".repeat(64)).result());
        assertEquals("17",Files.readString(project.resolve(JdkManager.PROJECT_PIN_FILE)).trim());
        assertFalse(Files.exists(temp.resolve("state")));
        fixture("other-jdk17","17.0.11");
        var ambiguous = manager.verifySelection(project,roots,digest);
        assertEquals("AMBIGUOUS",ambiguous.result());
        assertNull(ambiguous.selectedVersion());
        manager.pinProject(project,"21");
        var missing = manager.verifySelection(project,roots,digest);
        assertEquals("MISSING",missing.result());
        assertNull(missing.major());
    }

    @Test void refusesOversizedAndLinkedLaunchersBeforeAnySuccessfulReport() throws Exception {
        Path project = Files.createDirectories(temp.resolve("project"));
        Path launcher = fixture("jdk21","21.0.5");
        var manager = new JdkManager(temp.resolve("state"));
        var roots = List.of(temp.resolve("jdks"));
        String digest = sha(launcher);
        assertEquals("MATCH",manager.verifySelection(project,roots,digest).result());
        try (var channel = java.nio.channels.FileChannel.open(launcher,java.nio.file.StandardOpenOption.WRITE)) {
            channel.position(64L*1024*1024);
            channel.write(java.nio.ByteBuffer.wrap(new byte[]{0}));
        }
        assertThrows(SecurityException.class,() -> manager.verifySelection(project,roots,digest));
        Files.delete(launcher);
        Path outside = Files.writeString(temp.resolve("outside"),"fixture");
        try {
            Files.createSymbolicLink(launcher,outside);
        } catch (UnsupportedOperationException | java.nio.file.FileSystemException e) {
            org.junit.jupiter.api.Assumptions.abort("Symlink creation unavailable");
        }
        assertThrows(SecurityException.class,() -> manager.verifySelection(project,roots,sha(outside)));
        Files.delete(launcher);
        if (outside.getFileSystem().supportedFileAttributeViews().contains("unix")) {
            Files.createLink(launcher,outside);
            assertThrows(SecurityException.class,() -> manager.verifySelection(project,roots,sha(outside)));
        }
    }

    @Test void rejectsInvalidOrAmbiguousReleaseMetadataAndLinks() throws Exception {
        Path project=Files.createDirectory(temp.resolve("project"));
        Path bin=fixture("jdk21","21.0.5");
        Path release=bin.getParent().getParent().resolve("release");
        var manager=new JdkManager(temp.resolve("state"));
        var roots=List.of(temp.resolve("jdks"));
        String digest=sha(bin);
        for(String text:List.of("JAVA_VERSION=\"21.0.5 \"\n",
                "JAVA_VERSION=\"21.0.5\n\"\n", "JAVA_VERSION=\"21.0.5\"\nJAVA_VERSION=\"21.0.6\"\n",
                "OTHER_JAVA_VERSION=\"21.0.5\"\n", "JAVA_VERSION=\"21.0.5\"\nJAVA_VERSION=invalid\n")) {
            Files.writeString(release,text);
            assertThrows(SecurityException.class,() -> manager.verifySelection(project,roots,digest));
        }
        Path outside=Files.writeString(temp.resolve("release-other"),"JAVA_VERSION=\"21.0.5\"\n");
        Files.delete(release);
        try { Files.createSymbolicLink(release,outside); }
        catch (UnsupportedOperationException | java.nio.file.FileSystemException e) {
            org.junit.jupiter.api.Assumptions.abort("Symlink creation unavailable");
        }
        assertThrows(SecurityException.class,() -> manager.verifySelection(project,roots,digest));
        Files.delete(release);
        if (outside.getFileSystem().supportedFileAttributeViews().contains("unix")) {
            Files.createLink(release,outside);
            assertThrows(SecurityException.class,() -> manager.verifySelection(project,roots,digest));
        }
    }

    @Test void cliProducesOnlyFixedRedactedFieldsAndValidatesOptions() throws Exception {
        Path project=Files.createDirectory(temp.resolve("project"));
        Path binary=fixture("jdk21","21.0.5");
        var original=System.getProperty("user.home");
        var originalLocale=Locale.getDefault();
        Locale.setDefault(Locale.forLanguageTag("ar-EG"));
        System.setProperty("user.home",temp.resolve("synthetic-home").toString());
        try {
            var out=new ByteArrayOutputStream();var err=new ByteArrayOutputStream();
            var stdout=new PrintStream(out);var stderr=new PrintStream(err);
            String digest=sha(binary);
            String[] args={"jdk","verify-selection","--project",project.toString(),
                    "--root",temp.resolve("jdks").toString(),"--sha256",digest,"--json"};
            assertEquals(0,OpenVeyraCli.run(args,stdout,stderr));
            assertEquals(0,err.size());
            String json=out.toString().trim();
            assertEquals("{\"schemaVersion\":1,\"kind\":\"openveyra-jdk-integrity\",\"source\":\"BUILT_IN\","
                    + "\"requestedVersion\":\"21\",\"resolution\":\"UNIQUE\",\"matches\":1,"
                    + "\"selectedVersion\":\"21.0.5\",\"major\":21,\"result\":\"MATCH\"}",json);
            assertFalse(json.contains(temp.toString()));
            assertFalse(json.contains(digest));
            out.reset(); args[7]="0".repeat(64);
            assertEquals(2,OpenVeyraCli.run(args,stdout,stderr));
            assertTrue(out.toString().contains("\"result\":\"MISMATCH\""));
            out.reset();
            assertEquals(2,OpenVeyraCli.run(new String[]{"jdk","verify-selection","--sha256","placeholder","--json"},stdout,stderr));
            assertEquals(0,out.size());
            assertFalse(err.toString().contains("placeholder"));
        } finally {
            if(original==null)System.clearProperty("user.home");else System.setProperty("user.home",original);
            Locale.setDefault(originalLocale);
        }
    }
}
