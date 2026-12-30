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
}
