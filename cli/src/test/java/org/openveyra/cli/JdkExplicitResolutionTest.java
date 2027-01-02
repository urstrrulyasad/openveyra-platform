package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Side-by-side developer fixtures, no synthetic launcher execution. */
class JdkExplicitResolutionTest {
    @TempDir Path temp;

    private Path stage(String folder, String releaseText) throws Exception {
        Path jdk = Files.createDirectories(temp.resolve("installed").resolve(folder).resolve("app-jdk"));
        Files.createDirectories(jdk.resolve("bin"));
        Files.writeString(jdk.resolve("bin").resolve(System.getProperty("os.name").startsWith("Windows")
                ? "java.exe" : "java"), "metadata-only fixture");
        Files.writeString(jdk.resolve("release"), releaseText);
        return jdk;
    }

    @Test void homeRefusesUncertainSiblingAndNeverChangesPreference() throws Exception {
        Path root = temp.resolve("installed");
        Path project = Files.createDirectory(temp.resolve("project"));
        Path good = stage("jdk-21","JAVA_VERSION=\"21.0.5\"\n");
        Path other = stage("jdk-other","JAVA_VERSION=\"17.0.10\"\n");
        Path pin = Files.writeString(project.resolve(JdkManager.PROJECT_PIN_FILE),"21\n");
        String originalHome = System.getProperty("user.home");
        System.setProperty("user.home",temp.toString());
        try {
            var manager = new JdkManager(temp.resolve(".openveyra"));
            manager.setActiveDefault("17");
            Path state = temp.resolve(".openveyra/jdk-selection-v2");
            byte[] original = Files.readAllBytes(state);
            var log = new ByteArrayOutputStream();
            var err = new ByteArrayOutputStream();
            var out = new PrintStream(log);
            var stderr = new PrintStream(err);
            String[] home = {"jdk","home","--project",project.toString(),"--root",root.toString()};
            assertEquals(0,OpenVeyraCli.run(home,out,stderr));
            assertEquals(good.toRealPath().toString(),log.toString().strip());
            for (String malformed : List.of("JAVA_VERSION=invalid\n",
                    "JAVA_VERSION=\"17.0.10\"\nJAVA_VERSION=\"21.0.5\"\n",
                    "OTHER_JAVA_VERSION=\"17.0.10\"\n")) {
                Files.writeString(other.resolve("release"),malformed);
                log.reset();
                err.reset();
                assertEquals(1,OpenVeyraCli.run(home,out,stderr));
                assertEquals(0,log.size());
                assertTrue(err.toString().contains("JDK release metadata refused"));
                assertArrayEquals(original,Files.readAllBytes(state));
                assertEquals("21\n",Files.readString(pin));
                // A narrower explicitly trusted root still resolves correctly.
                home[5] = good.toString();
                log.reset();
                assertEquals(0,OpenVeyraCli.run(home,out,stderr));
                assertEquals(good.toRealPath().toString(),log.toString().strip());
                home[5] = root.toString();
            }
            // Once the sibling has valid metadata, the broad root succeeds again.
            Files.writeString(other.resolve("release"),"JAVA_VERSION=\"17.0.10\"\n");
            log.reset();
            assertEquals(0,OpenVeyraCli.run(home,out,stderr));
            assertEquals(good.toRealPath().toString(),log.toString().strip());
            assertArrayEquals(original,Files.readAllBytes(state));
        } finally {
            if (originalHome == null) System.clearProperty("user.home");
            else System.setProperty("user.home",originalHome);
        }
    }

    @Test void strictResolutionDoesNotTreatUnreadableSiblingAsAbsent() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(temp.getFileSystem().supportedFileAttributeViews().contains("posix"));
        Path root = temp.resolve("installed");
        Path project = Files.createDirectory(temp.resolve("project"));
        Path good = stage("jdk-21","JAVA_VERSION=\"21.0.5\"\n");
        Path sibling = stage("jdk-other","JAVA_VERSION=\"17.0.10\"\n").getParent();
        var manager = new JdkManager(temp.resolve("preferences"));
        var permissions = Files.getPosixFilePermissions(sibling);
        try {
            // Pure fixture directory permissions, no OS configuration changes.
            Files.setPosixFilePermissions(sibling,java.util.Set.of(java.nio.file.attribute.PosixFilePermission.OWNER_READ));
            org.junit.jupiter.api.Assumptions.assumeFalse(Files.isRegularFile(sibling.resolve("app-jdk/release")),
                    "Host can read inaccessible fixture");
            assertFalse(Files.notExists(sibling.resolve("app-jdk/release")));
            // The ordinary inventory may omit the unreadable sibling, but strict
            // resolution must refuse uncertainty rather than selecting the other.
            assertEquals(1,manager.discover(List.of(root)).size());
            assertThrows(java.io.IOException.class,() -> manager.resolveInstallation(project,List.of(root)));
            assertEquals(good.toRealPath(),manager.resolveInstallation(project,List.of(good)).home());
            assertThrows(java.io.IOException.class,() -> manager.selectInstalled("21",List.of(root)));
            assertFalse(Files.exists(temp.resolve("preferences/jdk-selection-v2")));
        } finally {
            Files.setPosixFilePermissions(sibling,permissions);
        }
        assertEquals(good.toRealPath(),manager.resolveInstallation(project,List.of(root)).home());
    }

    @Test void confirmedAbsentOptionalRootsDoNotPreventResolution() throws Exception {
        Path project = Files.createDirectory(temp.resolve("project"));
        Path good = stage("jdk-21","JAVA_VERSION=\"21.0.5\"\n");
        var manager = new JdkManager(temp.resolve("preferences"));
        Path missing = temp.resolve("optional").resolve("uninstalled");
        assertEquals(good.toRealPath(),manager.resolveInstallation(project,List.of(missing,good)).home());
        assertFalse(Files.exists(missing));
        assertFalse(Files.exists(temp.resolve("preferences")));
    }

    @Test void runRefusesBeforeVersionProbeWhenOtherCandidateIsMalformed() throws Exception {
        Path project = Files.createDirectory(temp.resolve("project"));
        Path uncertain = stage("broken","JAVA_VERSION=invalid\n");
        Path real = Path.of(System.getProperty("java.home")).toRealPath();
        var manager = new JdkManager(temp.resolve("preferences"));
        manager.pinProject(project,Integer.toString(Runtime.version().feature()));
        // The valid candidate is the trusted JVM running this test. The bad
        // launcher cannot match or be probed under either old or new resolution.
        assertThrows(SecurityException.class, () ->
                manager.runJava(project,List.of(real,uncertain),List.of("-version")));
        // Real trusted selection is still accepted in isolation.
        assertEquals(real,manager.resolveInstallation(project,List.of(real)).home());
        assertFalse(Files.exists(temp.resolve("preferences")));
    }
}
