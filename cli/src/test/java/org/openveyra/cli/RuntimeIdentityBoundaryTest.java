package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class RuntimeIdentityBoundaryTest {
    @TempDir Path temp;
    private final Path current = Path.of(System.getProperty("java.home"));
    private final String java = System.getProperty("os.name").startsWith("Windows") ? "java.exe" : "java";

    private Path fixture(Path home) throws IOException {
        Path bin = Files.createDirectories(home.resolve("bin"));
        Path binary = Files.copy(current.resolve("bin").resolve(java), bin.resolve(java));
        if (!Files.isExecutable(binary)) assertTrue(binary.toFile().setExecutable(true));
        Files.writeString(home.resolve("release"), "IMPLEMENTOR=\"Fixture\"\n");
        return binary;
    }

    private void configure(Path home, String mode, int major) throws IOException {
        Files.writeString(temp.resolve("openveyra-runtime.properties"),
                "selectedJdkMajor=" + major + "\nbuildMode=" + mode + "\nappJdkDir="
                        + home.toString().replace('\\', '/') + "\n");
    }

    private void refused() {
        var info = RuntimeIdentity.detect("test", temp, path -> fail("Unexpected probe: " + path));
        assertTrue(info.appJdkPresent());
        assertEquals("UNKNOWN", info.appJdkVersion());
        assertEquals("UNKNOWN", info.appJdkVendor());
        assertEquals("APP_JDK_PROBE_FAILED", info.qualificationStatus());
    }

    @Test void onlyExplicitCurrentVmDevFixtureCanReportExternalIdentity() throws IOException {
        configure(current, "release", Runtime.version().feature());
        refused();
        configure(current, "dev", Runtime.version().feature());
        var dev = RuntimeIdentity.detect("test", temp, path -> fail("External probe"));
        assertEquals(System.getProperty("java.version"), dev.appJdkVersion());
        assertEquals("APP_JDK_NOT_BUNDLED", OpenVeyraCli.packageHealth(dev, temp));
        fixture(temp);
        configure(temp, "dev", 17);
        refused();
    }

    @Test void bundledIdentityUsesCanonicalProbeAndChecksMajor() throws IOException {
        Path binary = fixture(temp.resolve("app-jdk"));
        var probes = new ArrayList<Path>();
        for (int major : new int[]{17, 21}) {
            configure(Path.of("app-jdk"), "dev", major);
            var info = RuntimeIdentity.detect("test", temp, path -> {
                probes.add(path);
                return "17.0.1";
            });
            assertEquals(major == 17 ? "OK" : "APP_JDK_VERSION_MISMATCH", info.appJdkHealth());
            assertEquals("Fixture", info.appJdkVendor());
        }
        assertEquals(List.of(binary.toRealPath(), binary.toRealPath()), probes);
    }

    @Test @DisabledOnOs(OS.WINDOWS)
    void wholeHomeAliasAllowedButRedirectedBinAndLauncherRefused() throws IOException {
        Path home = temp.resolve("physical");
        Path binary = fixture(home);
        Files.createSymbolicLink(temp.resolve("app-jdk"), home);
        configure(Path.of("app-jdk"), "dev", 17);
        Path expected = binary.toRealPath();
        assertTrue(RuntimeIdentity.detect("test", temp, path -> {
            assertEquals(expected, path);
            return "17";
        }).appJdkUsable());
        Path linked = Files.createDirectory(temp.resolve("linked"));
        Files.createSymbolicLink(linked.resolve("bin"), home.resolve("bin"));
        configure(linked, "dev", 17);
        refused();
        Path redirected = Files.createDirectories(temp.resolve("redirected/bin"));
        Files.createSymbolicLink(redirected.resolve(java), binary);
        configure(redirected.getParent(), "dev", 17);
        refused();
        Files.createSymbolicLink(temp.resolve("outside"), current);
        configure(Path.of("outside"), "dev", 17);
        refused();
    }
}
