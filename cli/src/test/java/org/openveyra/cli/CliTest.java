package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

class CliTest {
    @TempDir
    Path temp;

    @Test
    void jdkManagerPinUseRollbackAndVerify() throws Exception {
        JdkManager mgr = new JdkManager(temp.resolve("state"));
        Path project = temp.resolve("app");
        assertEquals("21", mgr.resolveEffectiveVersion(project));

        mgr.setActiveDefault("17");
        assertEquals("17", mgr.resolveEffectiveVersion(project));

        mgr.setActiveDefault("25");
        assertEquals("25", mgr.resolveEffectiveVersion(project));

        assertEquals("17", mgr.rollbackDefault());
        assertEquals("17", mgr.resolveEffectiveVersion(project));

        mgr.pinProject(project, "11");
        assertEquals("11", mgr.resolveEffectiveVersion(project));

        Path sample = temp.resolve("jdk.bin");
        byte[] data = "synthetic-jdk-archive".getBytes(StandardCharsets.UTF_8);
        Files.write(sample, data);
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        assertTrue(JdkManager.verifySha256(sample, sha));
        assertFalse(JdkManager.verifySha256(sample, "0".repeat(64)));
    }

    @Test
    void jdkManagerDiscoversLocalInstalledJdk17() throws Exception {
        JdkManager mgr = new JdkManager(temp.resolve("state"));
        Path currentHome = Path.of(System.getProperty("java.home"));
        List<JdkManager.JdkInstallation> found = mgr.discover(List.of(currentHome));
        assertFalse(found.isEmpty());
        assertEquals(17, found.get(0).major());
    }

    @Test
    void sbomScannerHandlesNestedBootInfJarAndVersionCompare() throws Exception {
        ByteArrayOutputStream nestedOut = new ByteArrayOutputStream();
        try (ZipOutputStream nz = new ZipOutputStream(nestedOut)) {
            nz.putNextEntry(new ZipEntry("META-INF/maven/org.demo/core/pom.properties"));
            nz.write("groupId=org.demo\nartifactId=core\nversion=2.3.1\n".getBytes(StandardCharsets.UTF_8));
            nz.closeEntry();
        }
        Path outer = temp.resolve("app.jar");
        try (ZipOutputStream oz = new ZipOutputStream(Files.newOutputStream(outer))) {
            oz.putNextEntry(new ZipEntry("META-INF/maven/org.demo/app/pom.properties"));
            oz.write("groupId=org.demo\nartifactId=app\nversion=1.0.0\n".getBytes(StandardCharsets.UTF_8));
            oz.closeEntry();
            oz.putNextEntry(new ZipEntry("BOOT-INF/lib/core.jar"));
            oz.write(nestedOut.toByteArray());
            oz.closeEntry();
        }
        SbomScanner.Bom bom = SbomScanner.scanJar(outer);
        String json = bom.toCycloneDxJson();
        assertTrue(json.contains("pkg:maven/org.demo/app@1.0.0"));
        assertTrue(json.contains("pkg:maven/org.demo/core@2.3.1"));
        assertTrue(json.contains("\"dependencies\""));

        assertTrue(SbomScanner.compareVersions("1.2.2", "1.2.10") < 0);
        assertEquals(0, SbomScanner.compareVersions("1.0", "1.0.0"));
        assertTrue(SbomScanner.compareVersions("1.0.0-alpha1", "1.0.0") < 0);
        assertTrue(SbomScanner.compareVersions("1.0.0-sp1", "1.0.0") > 0);
    }

    @Test
    void minimalCliSurfaceSupportsAllApprovedCommandsAndJsonAndExitCodes() throws Exception {
        java.io.ByteArrayOutputStream outBuf = new java.io.ByteArrayOutputStream();
        java.io.ByteArrayOutputStream errBuf = new java.io.ByteArrayOutputStream();
        java.io.PrintStream out = new java.io.PrintStream(outBuf, true, StandardCharsets.UTF_8);
        java.io.PrintStream err = new java.io.PrintStream(errBuf, true, StandardCharsets.UTF_8);

        assertEquals(0, OpenVeyraCli.run(new String[]{"--version", "--json"}, out, err));
        assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("\"product\":\"OpenVeyra\""));

        outBuf.reset();
        assertEquals(0, OpenVeyraCli.run(new String[]{"--help"}, out, err));
        String help = outBuf.toString(StandardCharsets.UTF_8);
        for (String cmd : List.of("status", "studio", "diagnose", "scan", "optimize", "update", "doctor")) {
            assertTrue(help.contains(cmd), "help missing command: " + cmd);
        }

        outBuf.reset();
        assertEquals(0, OpenVeyraCli.run(new String[]{"status", "--json"}, out, err));
        assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("\"cloudRequired\":false"));

        outBuf.reset();
        assertEquals(0, OpenVeyraCli.run(new String[]{"doctor", "--json"}, out, err));
        assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("\"externalDepsRequired\":false"));

        outBuf.reset();
        assertEquals(0, OpenVeyraCli.run(new String[]{"diagnose", "--pid", "1234", "--json"}, out, err));
        assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("\"syncAi\":false"));

        outBuf.reset();
        assertEquals(0, OpenVeyraCli.run(new String[]{"optimize", "--pid", "1234", "--json"}, out, err));
        assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("\"autoMutation\":false"));

        outBuf.reset();
        assertEquals(0, OpenVeyraCli.run(new String[]{"update", "--json"}, out, err));
        assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("\"unsignedUpdatesRejected\":true"));

        // Unknown command returns non-zero exit code
        assertEquals(1, OpenVeyraCli.run(new String[]{"nonexistent"}, out, err));
    }

    @Test
    void recoveryAndLicenseCommandsWorkEndToEnd() throws Exception {
        Path cfg = temp.resolve("policy.conf");
        Files.writeString(cfg, "shield.mode=PROTECT\n", StandardCharsets.UTF_8);
        Path snap = temp.resolve("snap");
        Path restored = temp.resolve("restored");

        java.io.ByteArrayOutputStream outBuf = new java.io.ByteArrayOutputStream();
        java.io.ByteArrayOutputStream errBuf = new java.io.ByteArrayOutputStream();
        java.io.PrintStream out = new java.io.PrintStream(outBuf, true, StandardCharsets.UTF_8);
        java.io.PrintStream err = new java.io.PrintStream(errBuf, true, StandardCharsets.UTF_8);

        assertEquals(0, OpenVeyraCli.run(new String[]{"recovery", "snapshot", "--dir", snap.toString(), "--files", cfg.toString(), "--json"}, out, err));
        assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("\"files\":1"));

        outBuf.reset();
        assertEquals(0, OpenVeyraCli.run(new String[]{"recovery", "verify", "--dir", snap.toString(), "--json"}, out, err));
        assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("\"verified\":true"));

        outBuf.reset();
        assertEquals(0, OpenVeyraCli.run(new String[]{"recovery", "restore", "--dir", snap.toString(), "--target", restored.toString(), "--json"}, out, err));
        assertEquals("shield.mode=PROTECT\n", Files.readString(restored.resolve("policy.conf"), StandardCharsets.UTF_8));

        // Tamper snapshot file and confirm verify exits 2
        Files.writeString(snap.resolve("policy.conf"), "shield.mode=DISABLED\n", StandardCharsets.UTF_8);
        assertEquals(2, OpenVeyraCli.run(new String[]{"recovery", "verify", "--dir", snap.toString(), "--json"}, out, err));

        outBuf.reset();
        assertEquals(0, OpenVeyraCli.run(new String[]{"license", "--json"}, out, err));
        assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("\"essentialSecurityAllowed\":true"));
    }
}
