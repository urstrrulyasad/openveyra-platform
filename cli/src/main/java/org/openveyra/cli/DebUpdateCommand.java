package org.openveyra.cli;

import org.openveyra.security.PersistentAntiRollbackStore;
import org.openveyra.security.PersistentAntiRollbackStore.SignedPackage;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Clock;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/** Explicit local-only Debian maintenance. Never selected by verification or package startup. */
final class DebUpdateCommand implements PersistentAntiRollbackStore.OfflineInstaller {
    private final String name, major;
    private final SignedPackage next, prior;

    private DebUpdateLayout previousLayout;

    private DebUpdateCommand(String major, SignedPackage next, SignedPackage prior) {
        this.major = major;
        name = "openveyra-" + major;
        this.next = next;
        this.prior = prior;
    }

    static int run(String[] args, PrintStream out, PrintStream err) {
        if (args.length != 9 || !"--confirm-offline".equals(args[8]) || !args[2].matches("8|11|17|21|25")
                || !("activate-deb".equals(args[1]) || "recover-deb".equals(args[1]))
                || !"Linux".equals(System.getProperty("os.name"))) {
            err.println("Expected explicit Linux offline package maintenance arguments.");
            return 2;
        }
        try {
            // Verify the effective UID using an OS-owned utility, not a Java system property.
            requireRoot();
            var next = stage(args[3], args[6]);
            var prior = stage(args[4], args[6]);
            Path keyPath = trusted(Path.of(args[5]));
            Path state = trusted(Path.of(args[7]));
            trusted(state.resolveSibling("." + state.getFileName() + ".lock"));
            var key = OfflineUpdateCommand.key(OfflineUpdateCommand.readBounded(keyPath, 4096));
            var installer = new DebUpdateCommand(args[2], next, prior);
            var store = new PersistentAntiRollbackStore(state);
            boolean recover = args[1].equals("recover-deb");
            var result = store.installSignedPair(next, prior, key, Clock.systemUTC(), installer, recover);
            if (result == PersistentAntiRollbackStore.Outcome.RESTORED) {
                out.println("Prior signed package restored. Sequence unchanged. Service not started.");
                return recover ? 0 : 3;
            }
            out.println("Signed package verified and committed. Service not started.");
            return 0;
        } catch (Exception denied) {
            err.println("Package transaction refused or interrupted. Check stopped service, protected inputs, installed version and pending marker before retrying.");
            return 2;
        }
    }

    private static Path trusted(Path path) throws IOException {
        if (!path.isAbsolute() || !path.normalize().equals(path)
                || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) throw new SecurityException();
        for (Path p = path; p != null; p = p.getParent()) {
            var a = Files.readAttributes(p, "unix:uid,mode,isSymbolicLink,nlink", LinkOption.NOFOLLOW_LINKS);
            if ((int)a.get("uid") != 0 || ((int)a.get("mode") & 0022) != 0
                    || (boolean)a.get("isSymbolicLink") || (p.equals(path) && (int)a.get("nlink") != 1))
                throw new SecurityException("Unsafe administrator path");
        }
        return path;
    }

    private static SignedPackage stage(String location, String keyId) throws IOException {
        Path directory = Path.of(location);
        var manifest = OfflineUpdateCommand.manifest(
                OfflineUpdateCommand.readBounded(trusted(directory.resolve("manifest.txt")), 8192));
        if (!keyId.equals(manifest.keyId()) || !manifest.versionLabel().matches("[0-9][A-Za-z0-9.+-]{0,62}"))
            throw new SecurityException();
        return new SignedPackage(manifest, trusted(directory.resolve("payload.bin")));
    }

    private static ProcessBuilder command(String... args) {
        var builder = new ProcessBuilder(args).directory(Path.of("/").toFile());
        builder.environment().clear();
        builder.environment().putAll(Map.of("PATH", "/usr/sbin:/usr/bin:/sbin:/bin",
                "LC_ALL", "C", "DEBIAN_FRONTEND", "noninteractive", "HOME", "/root"));
        return builder.redirectError(ProcessBuilder.Redirect.DISCARD);
    }

    private static int waitFor(Process p, int seconds) throws IOException {
        try {
            p.getOutputStream().close();
            if (!p.waitFor(seconds, TimeUnit.SECONDS)) throw new IOException("Timed out");
            return p.exitValue();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted", e);
        } finally {
            if (p.isAlive()) p.destroyForcibly();
        }
    }

    static void requireRoot() throws IOException {
        if (!"0".equals(output("/usr/bin/id", "-u"))) throw new SecurityException();
    }

    static String serviceState(String major) throws IOException {
        if (!major.matches("8|11|17|21|25")) throw new SecurityException();
        return output("/usr/bin/systemctl", "--system", "--no-pager", "show",
                "--property=LoadState,ActiveState,SubState,MainPID", "openveyra-" + major + ".service");
    }

    private static String output(String... args) throws IOException {
        var p = command(args).start();
        try (var in = p.getInputStream()) {
            if (waitFor(p, 20) != 0) throw new IOException("Query failed");
            var data = in.readNBytes(513);
            if (data.length > 512) throw new IOException("Unexpected metadata");
            return new String(data, java.nio.charset.StandardCharsets.US_ASCII).stripTrailing();
        }
    }

    private void checkPackage(SignedPackage item) throws IOException {
        String file = item.payload().toString();
        if (!name.equals(output("/usr/bin/dpkg-deb", "-f", file, "Package"))
                || !"amd64".equals(output("/usr/bin/dpkg-deb", "-f", file, "Architecture"))
                || !item.manifest().versionLabel().equals(output("/usr/bin/dpkg-deb", "-f", file, "Version")))
            throw new SecurityException("Package identity refused");
    }

    private String collectorHash(SignedPackage item) throws IOException {
        return output("/usr/bin/dpkg-deb", "-f", item.payload().toString(), "X-OpenVeyra-Collector-SHA256");
    }

    private DebUpdateLayout installed(SignedPackage item) throws IOException {
        String status = output("/usr/bin/dpkg-query", "-W", "-f=${Status}|${Architecture}|${Version}", name);
        if (!status.equals("install ok installed|amd64|" + item.manifest().versionLabel())
                || !output("/usr/bin/dpkg", "--verify", name).isEmpty()) return null;
        Path base = Path.of("/opt/openveyra/jdk-" + major);
        var metadata = new java.util.Properties();
        try (var in = Files.newInputStream(trusted(base.resolve("openveyra-runtime.properties")))) {
            metadata.load(in);
        }
        Path compiler = base.resolve("app-jdk/bin/javac");
        if (Files.notExists(compiler, LinkOption.NOFOLLOW_LINKS)) return null;
        if (!(major.equals(metadata.getProperty("selectedJdkMajor"))
                && item.manifest().versionLabel().equals(metadata.getProperty("packageVersion"))
                && Files.isExecutable(trusted(base.resolve("app-jdk/bin/java")))
                && Files.isExecutable(trusted(compiler)) && Files.size(compiler) > 0
                && Files.isExecutable(trusted(base.resolve("mgmt-runtime/bin/java"))))) return null;
        return DebUpdateLayout.inspect(trusted(base.resolve("bin/openveyra-enterprise.jar")), collectorHash(item));
    }

    @Override public void preflight() throws IOException {
        LinuxServiceState.requireOffline(major);
        checkPackage(next);
        checkPackage(prior);
        previousLayout = installed(prior);
        if (previousLayout == null || !collectorHash(next).matches("[a-f0-9]{64}")
                || waitFor(command("/usr/bin/dpkg", "--compare-versions",
                next.manifest().versionLabel(), "gt", prior.manifest().versionLabel()).start(), 10) != 0)
            throw new SecurityException("Unexpected version");
    }

    private boolean install(SignedPackage item) throws IOException {
        checkPackage(item);
        // Applies to candidate, automatic restore and explicit interrupted recovery.
        // An uncertain state leaves the pending marker for an operator.
        LinuxServiceState.requireOffline(major);
        int code = waitFor(command("/usr/bin/dpkg", "--install", item.payload().toString())
                .redirectOutput(ProcessBuilder.Redirect.DISCARD).start(), 600);
        if (code != 0) {
            LinuxServiceState.requireOffline(major);
            return false;
        }
        var layout = installed(item);
        boolean verified = layout != null && (item == prior || layout.extendsHistory(previousLayout));
        LinuxServiceState.requireOffline(major);
        return verified;
    }

    @Override public boolean applyAndCheck() throws IOException {
        if (previousLayout == null) throw new SecurityException("Missing prior database layout");
        return install(next);
    }
    @Override public boolean restoreAndCheck() throws IOException { return install(prior); }
    @Override public boolean committedVersionPresent() throws IOException {
        boolean verified = installed(next) != null;
        LinuxServiceState.requireOffline(major);
        return verified;
    }
}
