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
