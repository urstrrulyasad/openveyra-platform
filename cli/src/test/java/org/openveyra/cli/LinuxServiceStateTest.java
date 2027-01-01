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

    @Test void packageOnlyImageAllowsOfflineMaintenanceOfOneSupportedMajor() throws Exception {
        Files.createDirectories(root.resolve("var/lib/openveyra/jdk-17"));
        LinuxServiceState.checkInstallation(root,"21",NEVER);
        assertThrows(IOException.class, () -> LinuxServiceState.checkInstallation(root,"17",NEVER));
        for (String invalid : List.of("22", "21.service", "../17"))
            assertThrows(IOException.class, () -> LinuxServiceState.checkInstallation(root,invalid,NEVER));
    }
}
