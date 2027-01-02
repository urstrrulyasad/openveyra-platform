package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

class PackageHealthTest {
    @TempDir Path base;

    @Test void rejectRuntimeWithoutRegularBundledCompiler() throws Exception {
        boolean windows = System.getProperty("os.name").toLowerCase().startsWith("windows");
        Path home = Files.createDirectories(base.resolve("app-jdk/bin")).getParent();
        Path launcher = home.resolve(windows ? "bin/java.exe" : "bin/java");
        Path compiler = home.resolve(windows ? "bin/javac.exe" : "bin/javac");
        Files.writeString(launcher, "fixture");
        if (!windows) assertTrue(launcher.toFile().setExecutable(true));
        var info = new RuntimeIdentity.Info("test","21",true,"21.0.1","fixture",home.toString(),
                "21","fixture","dev","DEV-FIXTURE-NOT-FOR-RELEASE");
        assertEquals("APP_COMPILER_NOT_BUNDLED", OpenVeyraCli.packageHealth(info, base));
        // A compiler finding cannot by itself authorize Studio operations.
        assertFalse(OpenVeyraCli.studioRuntimeReady(info, base));
        Files.createFile(compiler);
        if (!windows) assertTrue(compiler.toFile().setExecutable(true));
        assertFalse(OpenVeyraCli.appJdkBundled(info, base));
        Files.writeString(compiler, "fixture");
        assertTrue(OpenVeyraCli.appJdkBundled(info, base));
        if (!windows) {
            assertTrue(compiler.toFile().setExecutable(false, false));
            assertFalse(OpenVeyraCli.appJdkBundled(info, base));
            Files.delete(compiler);
            Files.createSymbolicLink(compiler, launcher);
            assertFalse(OpenVeyraCli.appJdkBundled(info, base));
        }
    }

    @Test
    void brokenExecutableCannotPassWithPlausibleReleaseMetadata() throws Exception {
        Path bin = Files.createDirectories(base.resolve("app-jdk/bin"));
        Files.write(bin.resolve(System.getProperty("os.name").toLowerCase().contains("win") ? "java.exe" : "java"), new byte[0]);
        Files.writeString(base.resolve("app-jdk/release"), "JAVA_VERSION=\"21.0.1\"\nIMPLEMENTOR=\"Test\"\n");
        withHome("selectedJdkMajor=21\nbuildMode=release\nqualificationStatus=QUALIFIED\n", () -> {
            var info = RuntimeIdentity.detect("test");
            assertTrue(info.appJdkPresent());
            assertFalse(info.appJdkUsable());
            assertEquals("UNKNOWN", info.appJdkVersion());
            assertEquals("APP_JDK_PROBE_FAILED", info.qualificationStatus());
            assertDoctorRejected("APP_JDK_PROBE_FAILED");
        });
    }

    @Test
    void liveRuntimeMustMatchSelectedMajorAndMustActuallyBeBundled() throws Exception {
        String home = System.getProperty("java.home").replace("\\", "/");
        int current = Runtime.version().feature();
        int other = current == 21 ? 17 : 21;
        withHome("selectedJdkMajor=" + other + "\nbuildMode=dev\nappJdkDir=" + home + "\n", () -> {
            var info = RuntimeIdentity.detect("test");
            assertTrue(info.appJdkPresent());
            assertFalse(info.appJdkUsable());
            assertEquals("APP_JDK_VERSION_MISMATCH", info.qualificationStatus());
            assertDoctorRejected("APP_JDK_VERSION_MISMATCH");
        });
        withHome("selectedJdkMajor=" + current + "\nbuildMode=dev\nappJdkDir=" + home + "\n", () -> {
            var info = RuntimeIdentity.detect("test");
            assertTrue(info.appJdkUsable());
            assertFalse(OpenVeyraCli.appJdkBundled(info, base));
            assertDoctorRejected("APP_JDK_NOT_BUNDLED");
        });
    }

    @Test
    void recognizesStudioInsideSpringBootJarButRejectsMissingOrCorruptJar() throws Exception {
        Path bin = Files.createDirectories(base.resolve("bin"));
        Path jar = bin.resolve("openveyra-enterprise.jar");
        assertFalse(OpenVeyraCli.studioBundled(base));
        Files.writeString(jar, "not a zip");
        assertFalse(OpenVeyraCli.studioBundled(base));
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(jar))) {
            zip.putNextEntry(new ZipEntry("BOOT-INF/classes/web/console/index.html"));
            zip.write("<html>Studio</html>".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        assertTrue(OpenVeyraCli.studioBundled(base));
    }

    private void assertDoctorRejected(String reason) {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (PrintStream out = new PrintStream(buffer, true, StandardCharsets.UTF_8)) {
            assertEquals(2, OpenVeyraCli.run(new String[]{"doctor", "--json"}, out, out));
        }
        String json = buffer.toString(StandardCharsets.UTF_8);
        assertTrue(json.contains("\"healthy\":false"), json);
        assertTrue(json.contains("\"healthReason\":\"" + reason + "\""), json);
    }

    private void withHome(String props, ThrowingRunnable action) throws Exception {
        Files.writeString(base.resolve("openveyra-runtime.properties"), props);
        String previous = System.getProperty("openveyra.home");
        try {
            System.setProperty("openveyra.home", base.toString());
            action.run();
        } finally {
            if (previous == null) System.clearProperty("openveyra.home");
            else System.setProperty("openveyra.home", previous);
        }
    }

    @FunctionalInterface
    private interface ThrowingRunnable { void run() throws Exception; }
}
