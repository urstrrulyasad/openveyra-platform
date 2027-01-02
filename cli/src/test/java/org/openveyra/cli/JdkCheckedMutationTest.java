package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class JdkCheckedMutationTest {
    @TempDir Path home;

    private Path fixture(String version) throws Exception {
        Path jdk = Files.createDirectories(home.resolve("jdks").resolve(version));
        Path bin = Files.createDirectory(jdk.resolve("bin"));
        Files.writeString(bin.resolve(System.getProperty("os.name").startsWith("Windows")
                ? "java.exe" : "java"), "synthetic launcher; never executed");
        return Files.writeString(jdk.resolve("release"), "JAVA_VERSION=\"" + version + "\"\n");
    }

    @Test void projectPinRequiresOneReleaseAndNeverReplacesAnExistingEntry() throws Exception {
        Path release = fixture("17.0.10");
        Path other = fixture("17.0.11");
        Path parent = Files.createDirectory(home.resolve("parent"));
        Path project = Files.createDirectory(parent.resolve("project"));
        Path inherited = Files.writeString(parent.resolve(JdkManager.PROJECT_PIN_FILE), "21\n");
        Path pin = project.resolve(JdkManager.PROJECT_PIN_FILE);
        String[] command = {"jdk", "pin-installed", "17", "--root", home.resolve("jdks").toString(),
                "--project", project.toString()};
        var out = new ByteArrayOutputStream();
        var stdout = new PrintStream(out);
        var stderr = new PrintStream(new ByteArrayOutputStream());
        String old = System.getProperty("user.home");
        System.setProperty("user.home", home.toString());
        try {
            var manager = new JdkManager(home.resolve(".openveyra"));
            manager.setActiveDefault("11");
            Path state = home.resolve(".openveyra/jdk-selection-v2");
            byte[] before = Files.readAllBytes(state);
            assertNotEquals(0, OpenVeyraCli.run(command, stdout, stderr));
            command[2] = "25";
            assertNotEquals(0, OpenVeyraCli.run(command, stdout, stderr));
            command[2] = "17.0.10";
            Files.writeString(other, "JAVA_VERSION=bad\n");
            assertNotEquals(0, OpenVeyraCli.run(command, stdout, stderr));
            assertFalse(Files.exists(pin));
            assertEquals(0, out.size());
            Files.writeString(other, "JAVA_VERSION=\"17.0.11\"\n");
            assertEquals(0, OpenVeyraCli.run(command, stdout, stderr));
            assertEquals("17.0.10\n", Files.readString(pin));
            out.reset();
            assertEquals(0, OpenVeyraCli.run(new String[]{"jdk", "home", "--project", project.toString(),
                    "--root", command[4]}, stdout, stderr));
            assertEquals(release.getParent().toRealPath().toString(), out.toString().strip());
            Files.writeString(pin, "11\n");
            assertNotEquals(0, OpenVeyraCli.run(command, stdout, stderr));
            assertEquals("11\n", Files.readString(pin));
            Files.delete(pin);
            command[2] = "17";
            command[4] = other.getParent().toString();
            assertEquals(0, OpenVeyraCli.run(command, stdout, stderr));
            assertEquals("17.0.11\n", Files.readString(pin));
            assertEquals("21\n", Files.readString(inherited));
            assertArrayEquals(before, Files.readAllBytes(state));
        } finally {
            if (old == null) System.clearProperty("user.home");
            else System.setProperty("user.home", old);
        }
    }

    @Test @org.junit.jupiter.api.condition.DisabledOnOs(org.junit.jupiter.api.condition.OS.WINDOWS)
    void checkedPinPreservesDanglingLink() throws Exception {
        Path release = fixture("17.0.10");
        Path pin = Files.createSymbolicLink(home.resolve(JdkManager.PROJECT_PIN_FILE), Path.of("missing"));
        var manager = new JdkManager(home.resolve(".openveyra"));
        assertThrows(java.io.IOException.class,
                () -> manager.pinInstalled(home, "17", java.util.List.of(release.getParent())));
        assertEquals(Path.of("missing"), Files.readSymbolicLink(pin));
        assertFalse(Files.exists(home.resolve("missing")));
        Path nested = Files.createDirectories(home.resolve("other/sub"));
        Path alias = Files.createSymbolicLink(home.resolve("alias"), nested);
        assertThrows(java.io.IOException.class,
                () -> manager.pinInstalled(alias, "17", java.util.List.of(release.getParent())));
        assertFalse(Files.exists(nested.resolve(JdkManager.PROJECT_PIN_FILE)));
    }

    @Test void malformedOrConflictingReleaseNeverChangesCheckedPreference() throws Exception {
        Path prior = fixture("21.0.5");
        Path next = fixture("17.0.10");
        String trustedRoot = home.resolve("jdks").toString();
        var out = new ByteArrayOutputStream();
        var err = new ByteArrayOutputStream();
        var stdout = new PrintStream(out);
        var stderr = new PrintStream(err);
        String[] select = {"jdk", "select-installed", "17", "--root", trustedRoot};
        String[] rollback = {"jdk", "rollback-installed", "--root", trustedRoot};
        Path state = home.resolve(".openveyra/jdk-selection-v2");
        String originalHome = System.getProperty("user.home");
        System.setProperty("user.home", home.toString());
        try {
            Files.writeString(next, "JAVA_VERSION=\"17.0.10\"\nJAVA_VERSION=\"21.0.5\"\n");
            assertNotEquals(0, OpenVeyraCli.run(select, stdout, stderr));
            assertFalse(Files.exists(state));
            assertEquals(0, out.size());

            Files.writeString(next, "JAVA_VERSION=\"17.0.10\"\n");
            assertEquals(0, OpenVeyraCli.run(select, stdout, stderr));
            byte[] snapshot = Files.readAllBytes(state);
            out.reset();
            Files.writeString(prior, "JAVA_VERSION=\"21.0.5\"\nJAVA_VERSION=\"21.0.5\"\n");
            assertNotEquals(0, OpenVeyraCli.run(rollback, stdout, stderr));
            assertArrayEquals(snapshot, Files.readAllBytes(state));
            assertEquals(0, out.size());

            Files.writeString(prior, "JAVA_VERSION=\"21.0.5\"\n");
            assertEquals(0, OpenVeyraCli.run(rollback, stdout, stderr));
            assertEquals("21", new JdkManager(state.getParent()).readActiveDefault());
            assertNotEquals(0, OpenVeyraCli.run(rollback, stdout, stderr));
        } finally {
            if (originalHome == null) System.clearProperty("user.home");
            else System.setProperty("user.home", originalHome);
        }
    }
}
