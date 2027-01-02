package org.openveyra.cli;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

/** Read-only checks; never stop, restart, enable or unmask the collector. */
final class LinuxServiceState {
    private static final Set<String> STOPPED = Set.of(
            "LoadState=loaded", "ActiveState=inactive", "SubState=dead", "MainPID=0");
    private static final List<String> UNIT_DIRS = List.of(
            "lib/systemd/system", "usr/lib/systemd/system", "etc/systemd/system", "run/systemd/system");

    private LinuxServiceState() {}

    @FunctionalInterface interface Probe { String state() throws IOException; }

    static void requireStopped(Probe probe) throws IOException {
        String state = probe.state();
        if (state == null) throw new IOException("Missing collector state");
        String[] lines = state.split("\n", -1);
        if (lines.length != STOPPED.size() || !Set.copyOf(Arrays.asList(lines)).equals(STOPPED))
            throw new IOException("Collector is not confirmed stopped");
    }

    static void requireOffline(String major) throws IOException {
        checkInstallation(Path.of("/"), major, () -> DebUpdateCommand.serviceState(major));
    }

    static void checkInstallation(Path root, String major, Probe probe) throws IOException {
        if (!major.matches("8|11|17|21|25")) throw new IOException("Invalid collector identity");
        Path manager = root.resolve("run/systemd/system");
        if (Files.isDirectory(manager, NOFOLLOW_LINKS)) {
            requireStopped(probe);
            return;
        }
        // Non-booted, package-only environments have no systemd unit or credentials.
        // A service installation without a reachable manager is *not* proof of downtime.
        if (!Files.notExists(manager, NOFOLLOW_LINKS)
                || !Files.notExists(root.resolve("var/lib/openveyra/jdk-" + major), NOFOLLOW_LINKS)
                || !Files.notExists(root.resolve("etc/openveyra/jdk-" + major + ".env"), NOFOLLOW_LINKS))
            throw new IOException("Cannot verify installed collector state");
        // A failed removal can leave the selected systemd drop-in or the
        // packaged boot enablement link behind even after the unit file is
        // gone. Treat those as service evidence rather than proof of an
        // unmanaged image; a dangling link is evidence too.
        String unit = "openveyra-" + major + ".service";
        for (String dir : UNIT_DIRS) {
            Path units = root.resolve(dir);
            for (String entry : List.of(unit, unit + ".d",
                    "multi-user.target.wants/" + unit, "multi-user.target.requires/" + unit)) {
                if (!Files.notExists(units.resolve(entry), NOFOLLOW_LINKS))
                    throw new IOException("Cannot verify collector unit");
            }
        }
    }
}
