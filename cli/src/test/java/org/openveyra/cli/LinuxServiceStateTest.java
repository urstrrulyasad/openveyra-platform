package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;

class LinuxServiceStateTest {
    @TempDir Path root;
    private static final String OFFLINE = "SubState=dead\nLoadState=loaded\nMainPID=0\nActiveState=inactive";
    private static final LinuxServiceState.Probe NEVER = () -> fail("No live service probes");

    @Test void managedHostMustReportAnUnambiguouslyStoppedUnit() throws Exception {
        Files.createDirectories(root.resolve("run/systemd/system"));
        LinuxServiceState.checkInstallation(root,"21",() -> OFFLINE);
        for (String state : List.of("", "inactive", OFFLINE.replace("inactive", "active"),
                OFFLINE.replace("loaded", "not-found"), OFFLINE.replace("loaded","masked"),
                OFFLINE.replace("dead", "start-pre"), OFFLINE.replace("0", "12"),
                OFFLINE.replace("MainPID=0","SubState=dead"), OFFLINE + "\nMainPID=0")) {
            assertThrows(IOException.class, () -> LinuxServiceState.checkInstallation(root,"21",() -> state));
        }
        assertThrows(IOException.class, () -> LinuxServiceState.checkInstallation(root,"21",() -> null));
        assertThrows(IOException.class, () -> LinuxServiceState.checkInstallation(root,"21",
                () -> { throw new IOException("Manager unavailable"); }));
    }

    @Test void rechecksEveryTimeAndDoesNotCacheAStoppedState() throws Exception {
        Files.createDirectories(root.resolve("run/systemd/system"));
        var hits = new AtomicInteger();
        LinuxServiceState.Probe changed = () -> hits.incrementAndGet() == 1 ? OFFLINE : OFFLINE.replace("0","8");
        LinuxServiceState.checkInstallation(root,"17",changed);
        assertThrows(IOException.class, () -> LinuxServiceState.checkInstallation(root,"17",changed));
        assertEquals(2,hits.get());
    }

    @Test void missingManagerDoesNotProveServiceStopped() throws Exception {
        for (String evidence : List.of("lib/systemd/system/openveyra-21.service",
                "usr/lib/systemd/system/openveyra-21.service", "etc/systemd/system/openveyra-21.service",
                "etc/openveyra/jdk-21.env", "var/lib/openveyra/jdk-21", "run/systemd/system")) {
            Path item = root.resolve(evidence);
            Files.createDirectories(item.getParent());
            Files.createFile(item);
            assertThrows(IOException.class, () -> LinuxServiceState.checkInstallation(root,"21",NEVER));
            assertTrue(Files.isRegularFile(item));
            Files.delete(item);
        }
    }

    @Test void selectedServiceOverrideOrEnablementEvidencePreventsPackageOnlyRecovery() throws Exception {
        // A run/systemd/system directory itself indicates the manager path;
        // the separate managed-host tests already require a live stopped probe.
        for (String location : List.of("lib/systemd/system", "usr/lib/systemd/system",
                "etc/systemd/system")) {
            Path units = root.resolve(location);
            Files.createDirectories(units);
            Path override = Files.createDirectory(units.resolve("openveyra-21.service.d"));
            Path file = Files.writeString(override.resolve("administrator.conf"), "synthetic override");
            assertThrows(IOException.class, () -> LinuxServiceState.checkInstallation(root,"21",NEVER));
            LinuxServiceState.checkInstallation(root,"17",NEVER);
            assertEquals("synthetic override", Files.readString(file));
            Files.delete(file);
            Files.delete(override);

            for (String target : List.of("multi-user.target.wants", "multi-user.target.requires")) {
                Path wants = Files.createDirectories(units.resolve(target));
                Path enablement = wants.resolve("openveyra-21.service");
                // On POSIX use the actual dangling link shape left by a removed unit;
                // Windows fixture runners need not have permission to create links.
                boolean link = Files.getFileStore(root).supportsFileAttributeView("posix");
                if (link) Files.createSymbolicLink(enablement, Path.of("../openveyra-21.service"));
                else Files.writeString(enablement, "synthetic enablement");
                assertThrows(IOException.class, () -> LinuxServiceState.checkInstallation(root,"21",NEVER));
                LinuxServiceState.checkInstallation(root,"17",NEVER);
                assertTrue(Files.exists(enablement, java.nio.file.LinkOption.NOFOLLOW_LINKS));
                Files.delete(enablement);
                Files.delete(wants);
            }
            Files.delete(units);
        }
        LinuxServiceState.checkInstallation(root,"21",NEVER);
    }

    @Test void packageOnlyImageAllowsOfflineMaintenanceOfOneSupportedMajor() throws Exception {
        Files.createDirectories(root.resolve("var/lib/openveyra/jdk-17"));
        LinuxServiceState.checkInstallation(root,"21",NEVER);
        assertThrows(IOException.class, () -> LinuxServiceState.checkInstallation(root,"17",NEVER));
        for (String invalid : List.of("22", "21.service", "../17"))
            assertThrows(IOException.class, () -> LinuxServiceState.checkInstallation(root,invalid,NEVER));
    }
}
