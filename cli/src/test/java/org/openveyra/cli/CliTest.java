package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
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
    void jdkManagerDiscoversCurrentInstalledJdk() throws Exception {
        JdkManager mgr = new JdkManager(temp.resolve("state"));
        Path currentHome = Path.of(System.getProperty("java.home"));
        List<JdkManager.JdkInstallation> found = mgr.discover(List.of(currentHome));
        assertFalse(found.isEmpty());
        assertEquals(Runtime.version().feature(), found.get(0).major());
    }

    @Test
    void sbomScannerSeparatesInventoryFromVulnerabilityScan() throws Exception {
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

        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        PrintStream out = new PrintStream(outBuf, true, StandardCharsets.UTF_8);
        PrintStream err = new PrintStream(errBuf, true, StandardCharsets.UTF_8);

        assertEquals(0, OpenVeyraCli.run(new String[]{"scan", "--file", outer.toString(), "--json"}, out, err));
        String noDbJson = outBuf.toString(StandardCharsets.UTF_8);
        assertTrue(noDbJson.contains("\"osvDatabaseLoaded\":false"));
        assertTrue(noDbJson.contains("\"vulnerabilitiesEvaluated\":false"));

        Path osvDb = temp.resolve("osv.json");
        Files.writeString(osvDb, "{\"pkg:maven/org.demo/core@2.3.1\":\"GHSA-test-0001\"}\n", StandardCharsets.UTF_8);
        outBuf.reset();
        assertEquals(3, OpenVeyraCli.run(new String[]{"scan", "--file", outer.toString(), "--osv-db", osvDb.toString(), "--json"}, out, err));
        String matched = outBuf.toString(StandardCharsets.UTF_8);
        assertTrue(matched.contains("\"osvDatabaseLoaded\":true"));
        assertTrue(matched.contains("GHSA-test-0001"));

        assertTrue(SbomScanner.compareVersions("1.2.2", "1.2.10") < 0);
        assertEquals(0, SbomScanner.compareVersions("1.0", "1.0.0"));
    }

    @Test
    void runtimeIdentityReportsIncompleteWhenAppJdkMissingAndRealBinaryWhenPresent() throws Exception {
        String prevHome = System.getProperty("openveyra.home");
        try {
            Path fakeBase = temp.resolve("missing-jdk-pkg");
            Files.createDirectories(fakeBase);
            Files.writeString(fakeBase.resolve("openveyra-runtime.properties"),
                    "selectedJdkMajor=21\nbuildMode=dev\nappJdkDir=app-jdk\n", StandardCharsets.UTF_8);
            System.setProperty("openveyra.home", fakeBase.toString());

            RuntimeIdentity.Info missing = RuntimeIdentity.detect("0.1.0-SNAPSHOT");
            assertFalse(missing.appJdkPresent());
            assertEquals("INCOMPLETE_DEV_PACKAGE", missing.qualificationStatus());
            assertEquals("MISSING", missing.appJdkVersion());

            // Now point appJdkDir at the real current java.home and verify live binary probe
            String realHome = System.getProperty("java.home").replace("\\", "/");
            Files.writeString(fakeBase.resolve("openveyra-runtime.properties"),
                    "selectedJdkMajor=" + Runtime.version().feature() + "\nbuildMode=dev\nappJdkDir=" + realHome + "\n", StandardCharsets.UTF_8);
            RuntimeIdentity.Info present = RuntimeIdentity.detect("0.1.0-SNAPSHOT");
            assertTrue(present.appJdkPresent());
            assertEquals(Runtime.version().feature(), JdkManager.parseMajor(present.appJdkVersion()));
            assertEquals(System.getProperty("java.version"), present.appJdkVersion());
            assertEquals("DEV-FIXTURE-NOT-FOR-RELEASE", present.qualificationStatus());
        } finally {
            if (prevHome == null) System.clearProperty("openveyra.home");
            else System.setProperty("openveyra.home", prevHome);
        }
    }

    @Test
    void minimalCliUsesLiveMxBeansAndRefusesFakeExternalPid() throws Exception {
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        PrintStream out = new PrintStream(outBuf, true, StandardCharsets.UTF_8);
        PrintStream err = new PrintStream(errBuf, true, StandardCharsets.UTF_8);

        assertEquals(0, OpenVeyraCli.run(new String[]{"--version", "--json"}, out, err));
        String ver = outBuf.toString(StandardCharsets.UTF_8);
        assertTrue(ver.contains("\"platformVersion\""));
        assertTrue(ver.contains("\"appJdkPresent\""));
        assertTrue(ver.contains("\"mgmtRuntimeVersion\""));
        assertTrue(ver.contains("\"qualificationStatus\""));

        outBuf.reset();
        assertEquals(0, OpenVeyraCli.run(new String[]{"--help"}, out, err));
        String help = outBuf.toString(StandardCharsets.UTF_8);
        for (String cmd : List.of("status", "studio", "diagnose", "scan", "optimize", "update", "doctor", "manage")) {
            assertTrue(help.contains(cmd), "help missing command: " + cmd);
        }

        outBuf.reset();
        assertEquals(0, OpenVeyraCli.run(new String[]{"diagnose", "--pid", "self", "--json"}, out, err));
        String diag = outBuf.toString(StandardCharsets.UTF_8);
        assertTrue(diag.contains("\"source\":\"mxbean-live\""));
        assertTrue(diag.contains("\"syncAi\":false"));
        assertTrue(diag.contains("\"liveThreads\""));

        // Non-existent PID must fail rather than echoing back fake telemetry
        assertEquals(2, OpenVeyraCli.run(new String[]{"diagnose", "--pid", "999999999", "--json"}, out, err));

        outBuf.reset();
        assertEquals(0, OpenVeyraCli.run(new String[]{"optimize", "--json"}, out, err));
        String opt = outBuf.toString(StandardCharsets.UTF_8);
        assertTrue(opt.contains("\"source\":\"mxbean-live\""));
        assertTrue(opt.contains("\"autoMutation\":false"));
        assertTrue(opt.contains("\"heapUsedPct\""));

        outBuf.reset();
        assertEquals(0, OpenVeyraCli.run(new String[]{"update", "--json"}, out, err));
        assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("\"unsignedUpdatesRejected\":true"));

        assertEquals(1, OpenVeyraCli.run(new String[]{"nonexistent"}, out, err));
    }

    @Test
    void diagnosticsRejectBroadcastAndMissingPidAndUseBundledJcmd() throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8);
        for (String invalid : List.of("0", "00", "01", "-1", "java", "123*", "9999999999")) {
            assertEquals(1, OpenVeyraCli.run(new String[]{"diagnose", "--pid", invalid, "--json"}, out, out));
        }
        assertEquals(1, OpenVeyraCli.run(new String[]{"diagnose", "--pid"}, out, out));
        for (String options : List.of("--allow-attach", "--pid self --allow-attach", "--pid self --pid 1",
                "--pid 1 --allow-attach --allow-attach", "--allow-attach=true", "--pid self --json --json")) {
            assertEquals(1, OpenVeyraCli.run(("diagnose " + options).split(" "), out, out));
        }
        Path install = temp.resolve("installed");
        Path mgmt = temp.resolve("management");
        assertEquals(mgmt.resolve("bin/jcmd"), OpenVeyraCli.diagnosticTool(install, mgmt, false));
        Files.createDirectories(install.resolve("app-jdk"));
        assertEquals(install.resolve("app-jdk/bin/jcmd"), OpenVeyraCli.diagnosticTool(install, mgmt, false));
        assertEquals(install.resolve("app-jdk/bin/jcmd.exe"), OpenVeyraCli.diagnosticTool(install, mgmt, true));
    }

    @Test
    void manageRecoveryAndLicenseCommandsWorkEndToEnd() throws Exception {
        Path cfg = temp.resolve("policy.conf");
        Files.writeString(cfg, "shield.mode=PROTECT\n", StandardCharsets.UTF_8);
        Path snap = temp.resolve("snap");
        Path restored = temp.resolve("restored");

        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        PrintStream out = new PrintStream(outBuf, true, StandardCharsets.UTF_8);
        PrintStream err = new PrintStream(errBuf, true, StandardCharsets.UTF_8);

        assertEquals(0, OpenVeyraCli.run(new String[]{"manage", "recovery", "snapshot", "--dir", snap.toString(), "--files", cfg.toString(), "--json"}, out, err));
        assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("\"files\":1"));

        outBuf.reset();
        assertEquals(0, OpenVeyraCli.run(new String[]{"manage", "recovery", "verify", "--dir", snap.toString(), "--json"}, out, err));
        assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("\"verified\":true"));

        Path inside = snap.resolve("unexpected/nested");
        outBuf.reset();
        assertNotEquals(0, OpenVeyraCli.run(new String[]{"manage", "recovery", "restore",
                "--dir", snap.toString(), "--target", inside.toString(), "--json"}, out, err));
        assertFalse(Files.exists(inside.getParent()));
        assertEquals(0, OpenVeyraCli.run(new String[]{"manage", "recovery", "verify", "--dir", snap.toString(), "--json"}, out, err));

        outBuf.reset();
        assertEquals(0, OpenVeyraCli.run(new String[]{"manage", "recovery", "restore", "--dir", snap.toString(), "--target", restored.toString(), "--json"}, out, err));
        assertEquals("shield.mode=PROTECT\n", Files.readString(restored.resolve("policy.conf"), StandardCharsets.UTF_8));

        Files.writeString(snap.resolve("policy.conf"), "shield.mode=DISABLED\n", StandardCharsets.UTF_8);
        assertEquals(2, OpenVeyraCli.run(new String[]{"manage", "recovery", "verify", "--dir", snap.toString(), "--json"}, out, err));

        outBuf.reset();
        assertEquals(0, OpenVeyraCli.run(new String[]{"manage", "license", "--json"}, out, err));
        assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("\"essentialSecurityAllowed\":true"));
    }
    @Test
    void studioUsesInstalledPortAndRejectsUrlInjection() {
        assertEquals(18088, OpenVeyraCli.studioPort(null, null, "18088"));
        assertEquals(18017, OpenVeyraCli.studioPort(null, "18017", "18021"));
        assertEquals(18025, OpenVeyraCli.studioPort("18025", "18017", "18021"));
        assertEquals(8080, OpenVeyraCli.studioPort(null, null, null));
        for (String invalid : List.of("0", "65536", "8080/example", "80@evil.example", "-1", "")) {
            assertThrows(IllegalArgumentException.class, () -> OpenVeyraCli.studioPort(invalid, null, null));
        }
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8);
        assertEquals(0, OpenVeyraCli.run(new String[]{"studio", "--port", "18021", "--no-browser"}, out, out));
        assertTrue(bytes.toString(StandardCharsets.UTF_8).contains("http://127.0.0.1:18021/console/index.html"));
        assertEquals(2, OpenVeyraCli.run(new String[]{"studio", "--port", "8080@example.invalid", "--no-browser"}, out, out));
    }

    @Test
    void tokenRotationRejectsAmbiguousOptionsWithoutLaunchingStudio() {
        var log = new ByteArrayOutputStream();
        var out = new PrintStream(log, true, StandardCharsets.UTF_8);
        for (String options : List.of("--rotate-token", "--rotate-token=read", "--rotate-token both",
                "--rotate-token read --start", "--stop --rotate-token ingest", "--rotate-token read --rotate-token ingest",
                "--rotate-token synthetic-sensitive-value")) {
            assertEquals(2, OpenVeyraCli.run(("studio " + options).split(" "), out, out));
        }
        if (!LocalWindowsStudio.windows())
            assertEquals(2, OpenVeyraCli.run(new String[]{"studio","--rotate-token","read"},out,out));
        assertFalse(log.toString(StandardCharsets.UTF_8).contains("synthetic-sensitive-value"));
        assertFalse(log.toString(StandardCharsets.UTF_8).contains("Studio URL"));
    }

    @Test
    void windowsStudioChecksExactLoopbackListenerAndOwner() {
        assertTrue(LocalWindowsStudio.listenerMatches(List.of(
                "TCP 127.0.0.1:18021 0.0.0.0:0 LISTENING 1234",
                "TCP 127.0.0.1:18021 127.0.0.1:51234 ESTABLISHED 1234"), 18021, 1234));
        assertFalse(LocalWindowsStudio.listenerMatches(List.of("TCP 127.0.0.1:18021 0.0.0.0:0 LISTENING 4321"), 18021, 1234));
        assertFalse(LocalWindowsStudio.listenerMatches(List.of("TCP 0.0.0.0:18021 0.0.0.0:0 LISTENING 1234"), 18021, 1234));
        assertFalse(LocalWindowsStudio.listenerMatches(List.of("TCP 127.0.0.1:18021 0.0.0.0:0 LISTENING 1234",
                "TCP 127.0.0.1:18021 0.0.0.0:0 LISTENING 1234"), 18021, 1234));
    }
}
