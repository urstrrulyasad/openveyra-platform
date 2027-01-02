package org.openveyra.cli;

import org.openveyra.security.PersistentAntiRollbackStore;
import org.openveyra.security.PersistentAntiRollbackStore.SignedPackage;
import org.openveyra.security.PersistentAntiRollbackStore.NativeRecoveryStep;
import org.openveyra.security.PersistentAntiRollbackStore.RecoveryPhase;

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
    private final Path priorCollector;

    private DebUpdateLayout previousLayout;
    private boolean completedCandidateAttempt;

    private DebUpdateCommand(String major, SignedPackage next, SignedPackage prior, Path priorCollector) {
        this.major = major;
        name = "openveyra-" + major;
        this.next = next;
        this.prior = prior;
        this.priorCollector = priorCollector;
    }

    static boolean validMutationArguments(String[] args) {
        boolean withCollector = args.length == 11 && "recover-deb".equals(args[1])
                && "--prior-collector".equals(args[9]) && !args[10].isBlank() && !args[10].startsWith("--");
        if ((args.length != 9 && !withCollector) || !"--confirm-offline".equals(args[8])
                || !args[2].matches("8|11|17|21|25")
                || !("activate-deb".equals(args[1]) || "recover-deb".equals(args[1]))) return false;
        if (withCollector) {
            try {
                Path archive = Path.of(args[10]);
                if (!archive.isAbsolute() || !archive.normalize().equals(archive)) return false;
            } catch (IllegalArgumentException invalid) { return false; }
        }
        return true;
    }

    static int run(String[] args, PrintStream out, PrintStream err) {
        if (!validMutationArguments(args) || !"Linux".equals(System.getProperty("os.name"))) {
            err.println("Expected explicit Linux offline package maintenance arguments. --prior-collector requires recover-deb and an absolute protected path.");
            return 2;
        }
        boolean withCollector = args.length == 11;
        // Refuse before querying the package manager or starting any native
        // transaction. The selected package may replace its own runtime/JARs.
        Path priorCollector;
        try {
            priorCollector = withCollector ? Path.of(args[10]) : null;
            var inputs = new java.util.ArrayList<>(java.util.List.of(
                    Path.of(args[3]), Path.of(args[4]), Path.of(args[5]), Path.of(args[7])));
            if (priorCollector != null) inputs.add(priorCollector);
            DebMaintenanceRuntime.requireExternal(args[2], inputs);
        } catch (Exception denied) {
            err.println("DEB maintenance requires a trusted JVM, CLI, classpath, working directory and retained inputs outside the selected JDK installation.");
            return 2;
        }
        try {
            // Verify the effective UID using an OS-owned utility, not a Java system property.
            requireRoot();
            boolean recover = args[1].equals("recover-deb");
            var next = stage(args[3], args[6], recover, DebUpdateCommand::trusted);
            var prior = stage(args[4], args[6], recover, DebUpdateCommand::trusted);
            Path keyPath = trusted(Path.of(args[5]));
            Path state = trusted(Path.of(args[7]));
            trusted(state.resolveSibling("." + state.getFileName() + ".lock"));
            var key = OfflineUpdateCommand.key(OfflineUpdateCommand.readBounded(keyPath, 4096));
            var installer = new DebUpdateCommand(args[2], next, prior, priorCollector);
            var store = new PersistentAntiRollbackStore(state);
            var result = store.installSignedPair(next, prior, key, Clock.systemUTC(), installer, recover);
            if (result == PersistentAntiRollbackStore.Outcome.RESTORED) {
                out.println("Prior signed package verified. Sequence unchanged. Service not started.");
                return recover ? 0 : 3;
            }
            out.println("Signed package verified and committed. Service not started.");
            return 0;
        } catch (PriorCollectorNotApplicable denied) {
            err.println("--prior-collector applies only to interrupted candidate restoration. Preserve the journal and review the installed state before retrying.");
            return 2;
        } catch (DebUpdateLayout.SchemaUnconfirmed denied) {
            err.println("Interrupted candidate schema not confirmed compatible with the retained prior layout. Preserve the journal and independently verify offline database recovery before proceeding.");
            return 2;
        } catch (Exception denied) {
            err.println("Package transaction refused or interrupted. dpkg or its maintainer scripts may still be running; confirm they have finished before recovery. Check stopped service, protected inputs, installed version and pending marker.");
            return 2;
        }
    }

    static int inspect(String[] args, PrintStream out, PrintStream err) {
        if (!(args.length == 8 || args.length == 9 && "--json".equals(args[8]))
                || !"update".equals(args[0]) || !"inspect-deb".equals(args[1])
                || !args[2].matches("8|11|17|21|25") || !args[6].matches("[A-Za-z0-9_.-]{1,64}")
                || !"Linux".equals(System.getProperty("os.name"))) {
            err.println("Expected Linux offline DEB inspection arguments and optional --json.");
            return 2;
        }
        try {
            requireRoot();
            var next = stage(args[3],args[6],false,DebUpdateCommand::trusted);
            var prior = stage(args[4],args[6],false,DebUpdateCommand::trusted);
            Path keyPath = trusted(Path.of(args[5]));
            Path state = trusted(Path.of(args[7]));
            trusted(state.resolveSibling("." + state.getFileName() + ".lock"));
            trusted(state.resolveSibling("." + state.getFileName() + ".pending"));
            var key = OfflineUpdateCommand.key(OfflineUpdateCommand.readBounded(keyPath,4096));
            var store = new PersistentAntiRollbackStore(state);
            var adapter = new DebUpdateCommand(args[2],next,prior,null);
            var step = store.inspectNativeRecovery(next,prior,key,Clock.systemUTC(),adapter::inspectRecovery);
            if (args.length == 9) out.println("{\"jdkMajor\":" + args[2] + ",\"nextAction\":\"" + step
                    + "\",\"activationPerformed\":false}");
            else out.println("DEB recovery observation: " + step + ". No package or state changed.");
            return out.checkError() ? 2 : 0;
        } catch (Exception denied) {
            err.println("DEB recovery inspection refused. Keep both packages and protected state; review manually.");
            return 2;
        }
    }

    /** Adapter restricted to read-only probes. In particular there is no package
     * install, repair, service-control or state-change capability in this interface. */
    interface Inspection {
        void requireOffline() throws IOException;
        void checkPackage(SignedPackage item) throws IOException;
        void requireVersionOrder() throws IOException;
        boolean installed(SignedPackage item) throws IOException;
    }

    private NativeRecoveryStep inspectRecovery(RecoveryPhase phase) throws IOException {
        return inspectRecovery(phase,next,prior,new Inspection() {
            public void requireOffline() throws IOException { LinuxServiceState.requireOffline(major); }
            public void checkPackage(SignedPackage item) throws IOException {
                DebUpdateCommand.this.checkPackage(item);
                if (!collectorHash(item).matches("[a-f0-9]{64}"))
                    throw new SecurityException("Missing package collector digest");
            }
            public void requireVersionOrder() throws IOException { DebUpdateCommand.this.requireVersionOrder(); }
            public boolean installed(SignedPackage item) throws IOException { return DebUpdateCommand.this.installed(item) != null; }
        });
    }

    static NativeRecoveryStep inspectRecovery(RecoveryPhase phase, SignedPackage next, SignedPackage prior,
                                               Inspection inspection) throws IOException {
        if (phase != RecoveryPhase.RESTORE_PREVIOUS && phase != RecoveryPhase.CHECK_COMMITTED)
            throw new SecurityException("Pending native recovery required");
        inspection.requireOffline();
        inspection.checkPackage(next);
        inspection.checkPackage(prior);
        inspection.requireVersionOrder();
        boolean nextInstalled = inspection.installed(next), priorInstalled = inspection.installed(prior);
        inspection.requireOffline();
        // Do not advise an automatic downgrade of an uncommitted candidate,
        // absent or partially configured installation. Existing explicit recovery
        // remains available after independent operator review.
        if (phase == RecoveryPhase.RESTORE_PREVIOUS && priorInstalled && !nextInstalled)
            return NativeRecoveryStep.CONFIRM_PREVIOUS;
        if (phase == RecoveryPhase.CHECK_COMMITTED && nextInstalled && !priorInstalled)
            return NativeRecoveryStep.CONFIRM_COMMITTED;
        throw new SecurityException("Uncertain installed package");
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

    static SignedPackage stage(String location, String keyId, boolean recover, RetainedPackagePath.Protection protection) throws IOException {
        Path directory = Path.of(location);
        var manifest = OfflineUpdateCommand.manifest(
                OfflineUpdateCommand.readBounded(RetainedPackagePath.require(directory.resolve("manifest.txt"), false, protection), 8192));
        if (!keyId.equals(manifest.keyId()) || !manifest.versionLabel().matches("[0-9][A-Za-z0-9.+-]{0,62}"))
            throw new SecurityException();
        return new SignedPackage(manifest, RetainedPackagePath.require(directory.resolve("payload.bin"), recover, protection));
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

    /**
     * Wait for a signed native package transaction, unlike the bounded queries
     * above. Once dpkg starts, forcible cancellation may leave maintainer
     * scripts or the package database in an unknown state. The signed store
     * keeps its pending journal on every IOException; never report this as a
     * completed failure eligible for automatic rollback.
     */
    static int awaitNativeInstall(Process process) throws IOException {
        try {
            process.getOutputStream().close();
            if (!process.waitFor(600, TimeUnit.SECONDS) || process.isAlive())
                throw new IOException("Native package transaction deadline; operation not confirmed");
            return process.exitValue();
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IOException("Native package wait interrupted; operation not confirmed", interrupted);
        }
        // Do not kill the package manager or launch a second transaction after
        // timeout/interruption. The operator must resolve the uncertain state.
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

    private String installedStatus() throws IOException {
        return output("/usr/bin/dpkg-query", "-W", "-f=${Status}|${Architecture}|${Version}", name);
    }

    private DebUpdateLayout installed(SignedPackage item) throws IOException {
        return installed(item,collectorHash(item));
    }

    private DebUpdateLayout installed(SignedPackage item, String signedCollectorHash) throws IOException {
        String status = installedStatus();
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
        return DebUpdateLayout.inspect(trusted(base.resolve("bin/openveyra-enterprise.jar")), signedCollectorHash);
    }

    @Override public void preflight() throws IOException {
        LinuxServiceState.requireOffline(major);
        checkPackage(next);
        checkPackage(prior);
        previousLayout = installed(prior);
        if (previousLayout == null || !collectorHash(next).matches("[a-f0-9]{64}"))
            throw new SecurityException("Unexpected version");
        requireVersionOrder();
    }

    private void requireVersionOrder() throws IOException {
        if (waitFor(command("/usr/bin/dpkg", "--compare-versions",
                next.manifest().versionLabel(), "gt", prior.manifest().versionLabel()).start(),10) != 0)
            throw new SecurityException("Unexpected version");
    }

    private boolean install(SignedPackage item) throws IOException {
        return install(item,null);
    }

    private boolean install(SignedPackage item, String expectedRestoreStatus) throws IOException {
        checkPackage(item);
        // Applies to candidate, automatic restore and explicit interrupted recovery.
        // An uncertain state leaves the pending marker for an operator.
        LinuxServiceState.requireOffline(major);
        if (expectedRestoreStatus != null && !expectedRestoreStatus.equals(installedStatus()))
            throw new IOException("Installed package changed before restoration");
        int code = awaitNativeInstall(command("/usr/bin/dpkg", "--install", item.payload().toString())
                .redirectOutput(ProcessBuilder.Redirect.DISCARD).start());
        if (item == next) completedCandidateAttempt = true;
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
    /** Exact prior confirmation, or a signed candidate known to this transaction. */
    enum RestorationObservation { EXACT_PRIOR, VERIFIED_CANDIDATE, COMPLETED_CANDIDATE_ATTEMPT, UNKNOWN }

    record RestorationDecision(RestorationObservation observation, String status) {}

    private static final class PriorCollectorNotApplicable extends SecurityException {}

    static void requirePriorCollectorApplicable(Path priorCollector, RestorationObservation observation) {
        if (priorCollector != null && observation != RestorationObservation.VERIFIED_CANDIDATE)
            throw new PriorCollectorNotApplicable();
    }

    interface Restoration {
        void requireOffline() throws IOException;
        void checkPrior() throws IOException;
        RestorationDecision observe() throws IOException;
        String installedStatus() throws IOException;
        boolean reinstallPrior(String expectedStatus) throws IOException;
    }

    static boolean restorePrevious(Restoration restoration) throws IOException {
        restoration.requireOffline();
        restoration.checkPrior();
        var decision = restoration.observe();
        restoration.requireOffline();
        if (!decision.status().equals(restoration.installedStatus()))
            throw new IOException("Installed package changed during recovery check");
        return switch (decision.observation()) {
            case EXACT_PRIOR -> true;
            case VERIFIED_CANDIDATE, COMPLETED_CANDIDATE_ATTEMPT -> restoration.reinstallPrior(decision.status());
            case UNKNOWN -> throw new SecurityException("Uncertain installed package; preserve recovery evidence");
        };
    }

    private static final java.util.Set<String> KNOWN_ATTEMPT_STATES = java.util.Set.of(
            "install ok installed", "install ok unpacked", "install ok half-configured",
            "install ok half-installed", "install reinstreq half-installed",
            "install ok triggers-awaited", "install ok triggers-pending");

    static boolean knownCandidateAttempt(String status, String version) {
        String suffix = "|amd64|" + version;
        return status.endsWith(suffix)
                && KNOWN_ATTEMPT_STATES.contains(status.substring(0, status.length() - suffix.length()));
    }

    interface RestorationEvidence {
        String installedStatus() throws IOException;
        boolean priorInstalled() throws IOException;
        void authenticateCandidate() throws IOException;
        boolean candidateInstalled() throws IOException;
        void requireCandidateSchemaCompatible() throws IOException;
    }

    static RestorationDecision observeRestoration(String priorVersion, String candidateVersion,
            boolean completedCandidateAttempt, RestorationEvidence evidence) throws IOException {
        String status = evidence.installedStatus();
        if (status.equals("install ok installed|amd64|" + priorVersion)) {
            return new RestorationDecision(evidence.priorInstalled()
                    ? RestorationObservation.EXACT_PRIOR : RestorationObservation.UNKNOWN,status);
        }
        // Automatic rollback within this invocation can restore its own
        // completed, authenticated candidate attempt even if its health check
        // failed. Unknown package identity or an interrupted wait is refused.
        if (completedCandidateAttempt && knownCandidateAttempt(status,candidateVersion))
            return new RestorationDecision(RestorationObservation.COMPLETED_CANDIDATE_ATTEMPT,status);
        if (!status.equals("install ok installed|amd64|" + candidateVersion))
            return new RestorationDecision(RestorationObservation.UNKNOWN,status);
        // In interrupted recovery, an installed candidate is a downgrade
        // decision, not prior-only confirmation. Authenticate the retained
        // candidate under the original store lock, then verify its installed
        // identity and archive. A missing/untrusted candidate is not evidence.
        evidence.authenticateCandidate();
        if (!evidence.candidateInstalled()) return new RestorationDecision(RestorationObservation.UNKNOWN,status);
        evidence.requireCandidateSchemaCompatible();
        evidence.authenticateCandidate();
        return new RestorationDecision(RestorationObservation.VERIFIED_CANDIDATE,status);
    }

    @Override public boolean restoreAndCheck() throws IOException {
        // The actual store always supplies a locked verification callback.
        // A direct invocation cannot authorize an interrupted candidate downgrade.
        return restoreAndCheck(() -> { throw new SecurityException("Missing candidate authentication"); });
    }

    @Override public boolean restoreAndCheck(PersistentAntiRollbackStore.RecoveryCandidateCheck candidateCheck)
            throws IOException {
        return restorePrevious(new Restoration() {
            public void requireOffline() throws IOException { LinuxServiceState.requireOffline(major); }
            public void checkPrior() throws IOException {
                checkPackage(prior);
                if (!collectorHash(prior).matches("[a-f0-9]{64}"))
                    throw new SecurityException("Missing prior package collector digest");
            }
            public RestorationDecision observe() throws IOException {
                var result = observeRestoration(prior.manifest().versionLabel(),next.manifest().versionLabel(),
                        completedCandidateAttempt,new RestorationEvidence() {
                    public String installedStatus() throws IOException { return DebUpdateCommand.this.installedStatus(); }
                    public boolean priorInstalled() throws IOException { return installed(prior) != null; }
                    public void authenticateCandidate() throws IOException { candidateCheck.verify(); }
                    private DebUpdateLayout candidateLayout;
                    private String candidateHash;
                    public boolean candidateInstalled() throws IOException {
                        checkPackage(next);
                        requireVersionOrder();
                        candidateHash = collectorHash(next);
                        candidateLayout = installed(next,candidateHash);
                        return candidateLayout != null;
                    }
                    public void requireCandidateSchemaCompatible() throws IOException {
                        // Both package control digests are covered by the locked
                        // signed-pair check. A separately retained prior JAR is
                        // optional only when its bytes must match the candidate.
                        String priorHash = collectorHash(prior);
                        Path archive = priorCollector == null ? null : trusted(priorCollector);
                        DebUpdateLayout.requireUnchangedSchema(priorHash,candidateHash,archive,candidateLayout);
                    }
                });
                requirePriorCollectorApplicable(priorCollector,result.observation());
                return result;
            }
            public String installedStatus() throws IOException { return DebUpdateCommand.this.installedStatus(); }
            public boolean reinstallPrior(String expectedStatus) throws IOException { return install(prior,expectedStatus); }
        });
    }
    @Override public boolean committedVersionPresent() throws IOException {
        requirePriorCollectorApplicable(priorCollector,null);
        boolean verified = installed(next) != null;
        LinuxServiceState.requireOffline(major);
        return verified;
    }
}
