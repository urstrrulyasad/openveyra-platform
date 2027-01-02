package org.openveyra.cli;

import java.awt.Desktop;
import java.lang.management.GarbageCollectorMXBean;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryMXBean;
import java.lang.management.OperatingSystemMXBean;
import java.lang.management.RuntimeMXBean;
import java.lang.management.ThreadMXBean;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

/**
 * Simple, optional post-installation OpenVeyra CLI (pure Java, zero Python required).
 * Reports verified runtime identity, performs real MXBean/jcmd diagnostics, separates SBOM
 * inventory from OSV vulnerability evaluation, and groups advanced ops under {@code manage}.
 */
public final class OpenVeyraCli {
    public static final String VERSION = "0.1.0-SNAPSHOT";

    private OpenVeyraCli() {}

    public static void main(String[] args) {
        int code = run(args, System.out, System.err);
        if (code != 0) {
            System.exit(code);
        }
    }

    static int run(String[] args, java.io.PrintStream out, java.io.PrintStream err) {
        try {
            if (args.length == 0 || "--help".equals(args[0]) || "-h".equals(args[0])) {
                printHelp(out);
                return 0;
            }
            boolean json = hasFlag(args, "--json");
            if ("--version".equals(args[0]) || "-v".equals(args[0])) {
                return handleVersion(json, out);
            }
            Path stateDir = Path.of(System.getProperty("user.home"), ".openveyra");
            JdkManager manager = new JdkManager(stateDir);
            return switch (args[0]) {
                case "status" -> handleStatus(manager, json, out);
                case "studio" -> handleStudio(args, out, err);
                case "service" -> LinuxServiceTokens.run(args, out, err);
                case "diagnose" -> handleDiagnose(args, json, out, err);
                case "scan" -> handleScan(args, json, out, err);
                case "inventory" -> RuntimeInventoryCommand.run(args, out, err);
                case "optimize" -> OptimizeCommand.run(args, out, err);
                case "update" -> handleUpdate(args, json, out, err);
                case "doctor" -> handleDoctor(manager, json, out);
                case "manage" -> handleManage(manager, args, json, out, err);
                case "sbom" -> handleScan(new String[]{"scan", "--file", args.length > 1 ? args[1] : "", "--json"}, true, out, err);
                case "jdk" -> handleAdvancedJdk(manager, args, out, err);
                case "recovery" -> handleRecovery(args, json, out, err);
                case "license" -> handleLicense(json, out);
                default -> {
                    err.println("Unknown command: " + args[0] + " (run 'openveyra --help')");
                    yield 1;
                }
            };
        } catch (Exception e) {
            err.println("OpenVeyra error: " + e.getMessage());
            return 1;
        }
    }

    private static void printHelp(java.io.PrintStream out) {
        out.println("Usage: openveyra <command> [options]");
        out.println();
        out.println("Commands:");
        out.println("  --version              Display platform, application JDK, and management runtime identity");
        out.println("  --help                 Display available commands");
        out.println("  status [--json]        Display platform, runtime qualification, and JVM health");
        out.println("  studio [--port <p>]    Open Studio (starts the bundled local Windows runtime when needed)");
        out.println("  studio --rotate-token read|ingest    Rotate one private token while Windows Studio is stopped");
        out.println("  service rotate-token read|ingest   Linux admin only; stop this installed collector first");
        out.println("  diagnose [--pid self]  Inspect live JVM MXBeans without attach");
        out.println("  diagnose --pid <id> --allow-attach  Authorized local VM version only, outside Banking Mode");
        out.println("  diagnose --isolated-heap <used-bytes> <max-bytes> [--json]  Confined, read-only heap advisory");
        out.println("  diagnose --isolated-heap --instance <uuid> --port <loopback-port> [--received-at <epoch-ms>] [--json]");
        out.println("  scan --file <jar>      Archive dependency & security analysis (optional --osv-db, --target-jdk)");
        out.println("       --osv-signature <raw-signature> --osv-key <trusted-public.der>  Verify signed feed");
        out.println("       --reviews <json>  Annotate offline --osv-db findings without suppressing matches");
        out.println("  inventory correlate --snapshot <json> --archive <jar> [--archive <jar>] [--json]");
        out.println("  optimize [--self | --instance <uuid> --port <loopback-port>] [--json]   Read-only advice");
        out.println("  optimize --compare <experiment.json> [--json]   Review paired measurements; no changes");
        out.println("  update prepare-bundle|confirm-bundle|confirm-bundle-rollback <major> <key-id> --confirm-offline");
        out.println("         Windows admin: record or reconcile an external EXE operation; never runs the installer");
        out.println("  update inspect-deb <major> <next> <prior> <public-key> <key-id> <state> [--json]");
        out.println("  update inspect-msi <major> <key-id> [--json]     Read-only direct MSI recovery guidance");
        out.println("  update inspect-bundle <major> <key-id> [--json]  Read-only Windows EXE recovery guidance");
        out.println("  update verify-installed-bundle <major> <key-id> [--json]  Windows admin, read only");
        out.println("  update verify-bundle-pair <major> <candidate> <previous> <public-key> <key-id> <state> [--json]");
        out.println("  update --verify <file> --sha256 <hex>  Check integrity only (not a signature)");
        out.println("  update --verify-signed --manifest <file> --payload <file> --public-key <file>");
        out.println("         --key-id <id> --state <file> [--stage <new-dir>]  Verify/stage offline; never activate");
        out.println("    --snapshot-only: explicit read-only legacy snapshot verification; cannot stage");
        out.println("  update verify-pair <candidate-stage> <previous-stage> <public-key> <key-id> <state> [--json]");
        out.println("  update activate-deb|recover-deb <major> <candidate-stage> <previous-stage>");
        out.println("         <public-key> <key-id> <state> --confirm-offline  Linux admin only; changes packages");
        out.println("         recover-deb only: [--prior-collector <absolute-protected-jar>] for interrupted candidate restoration");
        out.println("  update bundle-status <major> [--json]  Inspect local Windows EXE registration only");
        out.println("  update activate-msi|recover-msi <major> <key-id> --confirm-offline");
        out.println("         Windows admin only; uses the protected local maintenance directory");
        out.println("  update state init --state <new-file> --installed-sequence <n>");
        out.println("  update state recovery --state <file> [--json]  Inspect interrupted package work without changing it");
        out.println("  update state status --state <file>");
        out.println("  update state revoke --state <file> --key-id <id>  Permanently revoke a signing key");
        out.println("  doctor [--json]        Check bundled app JDK, mgmt runtime, Studio UI, and health");
        out.println("  jdk list               List locally discovered application JDKs (metadata only)");
        out.println("  jdk verify-selection --sha256 <digest> [--project <dir>] [--root <trusted-dir>] [--json]");
        out.println("  jdk explain [--project <dir>] [--root <trusted-dir>] [--json]");
        out.println("  jdk pin-installed <version> [--project <dir>] [--root <trusted-dir>]  Create a new project pin for one installed release");
        out.println("  jdk select-installed <version> [--root <trusted-dir>]  Require one discovered match");
        out.println("  jdk rollback-installed [--root <trusted-dir>]  Restore only an available selection");
        out.println("  jdk home [--project <dir>] [--root <trusted-dir>]  Resolve selected installed application JDK");
        out.println("  jdk run [--project <dir>] [--root <trusted-dir>] -- <java arguments>  Run selected Java");
        out.println("  manage <subcommand>    Advanced administration (recovery, license, jdk, ai, flow)");
    }

    private static int handleVersion(boolean json, java.io.PrintStream out) {
        RuntimeIdentity.Info info = RuntimeIdentity.detect(VERSION);
        if (json) {
            out.println(info.toJson());
        } else {
            out.printf("OpenVeyra %s [%s]%n", info.platformVersion(), info.qualificationStatus());
            out.printf("  Build mode         : %s%n", info.buildMode());
            out.printf("  Selected app JDK   : %s (present=%s)%n", info.selectedJdkMajor(), info.appJdkPresent());
            out.printf("  App JDK version    : %s (%s) @ %s%n", info.appJdkVersion(), info.appJdkVendor(), info.appJdkLocation());
            out.printf("  Mgmt runtime       : %s (%s)%n", info.mgmtRuntimeVersion(), info.mgmtRuntimeVendor());
        }
        return 0;
    }

    private static int handleStatus(JdkManager manager, boolean json, java.io.PrintStream out) throws Exception {
        RuntimeIdentity.Info info = RuntimeIdentity.detect(VERSION);
        List<JdkManager.JdkInstallation> jdks = manager.discover(JdkManager.defaultSearchRoots());
        String active = manager.resolveEffectiveVersion(Path.of("."));
        String health = packageHealth(info, RuntimeIdentity.resolveInstallBase());
        if (json) {
            out.printf("{\"status\":\"%s\",\"version\":\"%s\",\"activeJdk\":\"%s\",\"appJdkPresent\":%s,\"appJdkVersion\":\"%s\",\"mgmtRuntimeVersion\":\"%s\",\"discoveredJdks\":%d,\"cloudRequired\":false}%n",
                    health, VERSION, esc(active), info.appJdkPresent(), esc(info.appJdkVersion()), esc(info.mgmtRuntimeVersion()), jdks.size());
        } else {
            out.println("OpenVeyra status : " + health);
            out.println("App JDK bundled  : " + appJdkBundled(info, RuntimeIdentity.resolveInstallBase()) + " (" + info.appJdkVersion() + ")");
            out.println("Mgmt runtime     : " + info.mgmtRuntimeVersion());
            out.println("Active JDK       : " + active);
            out.println("Discovered JDKs  : " + jdks.size());
            out.println("Cloud required   : false");
        }
        return 0;
    }

    static int studioPort(String explicit, String property, String environment) {
        String raw = explicit != null ? explicit : property != null ? property : environment != null ? environment : "8080";
        if (!raw.matches("[0-9]{1,5}")) throw new IllegalArgumentException("Invalid Studio port");
        int value = Integer.parseInt(raw);
        if (value < 1 || value > 65535) throw new IllegalArgumentException("Invalid Studio port");
        return value;
    }

    private static int handleStudio(String[] args, java.io.PrintStream out, java.io.PrintStream err) {
        final int port;
        try {
            String requested = optionValue(args, "--port", null);
            if (hasFlag(args, "--port") && requested == null) throw new IllegalArgumentException();
            port = studioPort(requested, System.getProperty("openveyra.port"), System.getenv("OPENVEYRA_PORT"));
        } catch (IllegalArgumentException e) {
            err.println("Studio port must be an integer from 1 through 65535.");
            return 2;
        }
        if (java.util.Arrays.stream(args).anyMatch(v -> v.startsWith("--rotate-token"))) {
            if (args.length != 3 || !"--rotate-token".equals(args[1])
                    || !("read".equals(args[2]) || "ingest".equals(args[2])) || !LocalWindowsStudio.windows()) {
                err.println("Expected Windows studio --rotate-token read|ingest without other options.");
                return 2;
            }
            try {
                Path base = RuntimeIdentity.resolveInstallBase();
                var info = RuntimeIdentity.detect(VERSION);
                if (!studioRuntimeReady(info, base)) throw new IllegalStateException();
                new LocalWindowsStudio(base, info.selectedJdkMajor(), port).rotateToken(args[2]);
                out.println("Replaced the private " + args[2] + " token. Update that role's clients before restarting Studio.");
                return 0;
            } catch (Exception refused) {
                err.println("Rotation not confirmed. Check the Windows installation, stopped state and private token files.");
                return 1;
            }
        }
        boolean stop = hasFlag(args, "--stop"), start = hasFlag(args, "--start");
        boolean noBrowser = hasFlag(args, "--no-browser");
        if (start && stop) {
            err.println("Choose either Studio start or stop.");
            return 2;
        }
        if ((start || stop) && !LocalWindowsStudio.windows()) {
            err.println("Explicit Studio start/stop is supported by the installed Windows package; use the configured local service on Linux.");
            return 2;
        }
        if (LocalWindowsStudio.windows() && (start || stop || !noBrowser)) {
            try {
                Path base = RuntimeIdentity.resolveInstallBase();
                var info = RuntimeIdentity.detect(VERSION);
                boolean installed = studioRuntimeReady(info, base);
                if (installed) {
                    var launcher = new LocalWindowsStudio(base, info.selectedJdkMajor(), port);
                    if (stop) {
                        out.println(launcher.stop() ? "Stopped local OpenVeyra Studio." : "No managed local Studio process.");
                        return 0;
                    }
                    var result = launcher.start();
                    out.println(result.reused() ? "Local OpenVeyra Studio already running." : "Started local OpenVeyra Studio.");
                    out.println("Read token file (private to this Windows user): " + result.readTokenPath());
                } else if (start || stop) {
                    err.println("A physically bundled Windows package with Studio and private runtime is required.");
                    return 1;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                err.println("Local Studio operation interrupted.");
                return 1;
            } catch (Exception e) {
                err.println("Local Studio start/stop refused: " + e.getMessage());
                return 1;
            }
        }
        String url = "http://127.0.0.1:" + port + "/console/index.html";
        out.println("OpenVeyra Studio URL: " + url);
        try {
            if (!hasFlag(args, "--no-browser") && Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                Desktop.getDesktop().browse(URI.create(url));
            }
        } catch (Exception ignored) {
        }
        return 0;
    }

    private static int handleDiagnose(String[] args, boolean json, java.io.PrintStream out, java.io.PrintStream err) {
        if (java.util.Arrays.stream(args).anyMatch(value -> value.startsWith("--isolated-heap")))
            return HeapDiagnosticCommand.run(args, out, err);
        String pid = "self";
        boolean selected = false, allowAttach = false, seenJson = false;
        for (int i = 1; i < args.length; i++) {
            if ("--pid".equals(args[i]) && !selected && i + 1 < args.length) {
                pid = args[++i];
                selected = true;
            } else if ("--allow-attach".equals(args[i]) && !allowAttach) {
                allowAttach = true;
            } else if ("--json".equals(args[i]) && !seenJson) {
                seenJson = true;
            } else {
                err.println("Invalid or duplicate diagnostic option.");
                return 1;
            }
        }
        if (!"self".equals(pid)) {
            if (!pid.matches("[1-9][0-9]{0,8}")) {
                err.println("A positive numeric PID is required (or self).");
                return 1;
            }
            // Refuse before target lookup, command discovery or starting an attach tool.
            if (!allowAttach || !"false".equalsIgnoreCase(System.getenv("OPENVEYRA_BANKING_MODE"))) {
                err.println("External attach requires explicit consent outside Banking Mode.");
                return 2;
            }
            return diagnoseExternalPid(pid, json, out, err);
        }
        if (allowAttach) {
            err.println("Self diagnostics do not use attach.");
            return 1;
        }
        MemoryMXBean mem = ManagementFactory.getMemoryMXBean();
        ThreadMXBean threads = ManagementFactory.getThreadMXBean();
        RuntimeMXBean rt = ManagementFactory.getRuntimeMXBean();
        OperatingSystemMXBean os = ManagementFactory.getOperatingSystemMXBean();
        long gcCount = 0;
        long gcTimeMs = 0;
        for (GarbageCollectorMXBean gc : ManagementFactory.getGarbageCollectorMXBeans()) {
            long c = gc.getCollectionCount();
            long t = gc.getCollectionTime();
            if (c > 0) gcCount += c;
            if (t > 0) gcTimeMs += t;
        }
        long[] deadlocks = threads.findDeadlockedThreads();
        int deadlocked = deadlocks == null ? 0 : deadlocks.length;
        long heapUsed = mem.getHeapMemoryUsage().getUsed();
        long heapMax = mem.getHeapMemoryUsage().getMax();
        long nonHeapUsed = mem.getNonHeapMemoryUsage().getUsed();
        long currentPid = ProcessHandle.current().pid();
        if (json) {
            out.printf("{\"targetPid\":%d,\"source\":\"mxbean-live\",\"syncAi\":false,\"javaVersion\":\"%s\","
                            + "\"uptimeMs\":%d,\"heapUsedBytes\":%d,\"heapMaxBytes\":%d,\"nonHeapUsedBytes\":%d,"
                            + "\"liveThreads\":%d,\"peakThreads\":%d,\"deadlockedThreads\":%d,"
                            + "\"gcCollections\":%d,\"gcTimeMs\":%d,\"availableProcessors\":%d}%n",
                    currentPid, esc(System.getProperty("java.version")),
                    rt.getUptime(), heapUsed, heapMax, nonHeapUsed,
                    threads.getThreadCount(), threads.getPeakThreadCount(), deadlocked,
                    gcCount, gcTimeMs, os.getAvailableProcessors());
        } else {
            out.printf("Diagnostic target : PID %d (live MXBean)%n", currentPid);
            out.printf("Java version      : %s%n", System.getProperty("java.version"));
            out.printf("Heap used / max   : %d MiB / %d MiB%n", heapUsed / (1024 * 1024), heapMax / (1024 * 1024));
            out.printf("Threads (live/pk) : %d / %d (deadlocked=%d)%n", threads.getThreadCount(), threads.getPeakThreadCount(), deadlocked);
            out.printf("GC (count/time)   : %d / %d ms%n", gcCount, gcTimeMs);
        }
        return 0;
    }

    // Prefer the selected application JDK, not the private management runtime.
    // Source checkouts without a bundled JDK can still use their current runtime.
    static Path diagnosticTool(Path installBase, Path runtimeHome, boolean windows) {
        String name = windows ? "jcmd.exe" : "jcmd";
        Path applicationJdk = installBase.resolve("app-jdk");
        return Files.exists(applicationJdk)
                ? applicationJdk.resolve("bin").resolve(name)
                : runtimeHome.resolve("bin").resolve(name);
    }

    private static int diagnoseExternalPid(String pid, boolean json, java.io.PrintStream out, java.io.PrintStream err) {
        // Never let jcmd interpret 0 as "all JVMs", or accept names/globs.
        if (!pid.matches("[1-9][0-9]{0,8}")) return 1;
        if (ProcessHandle.of(Long.parseLong(pid)).filter(ProcessHandle::isAlive).isEmpty()) {
            err.println("Target PID is not running or is not accessible.");
            return 2;
        }
        Path jcmd = diagnosticTool(RuntimeIdentity.resolveInstallBase(), Path.of(System.getProperty("java.home")),
                LocalWindowsStudio.windows());
        if (!Files.isRegularFile(jcmd)) {
            err.println("External PID diagnostics require jcmd in the selected application JDK.");
            return 2;
        }
        Process p = null;
        try {
            p = new ProcessBuilder(jcmd.toString(), pid, "VM.version")
                    .redirectErrorStream(true)
                    .start();
            // Drain while waiting: a full stdout pipe must not deadlock the subprocess.
            // Never print arbitrary attach-tool errors (which may include local paths).
            final Process child = p;
            FutureTask<byte[]> reader = new FutureTask<>(() -> child.getInputStream().readNBytes(16_385));
            Thread drain = new Thread(reader, "openveyra-jcmd-output");
            drain.setDaemon(true);
            drain.start();
            if (!p.waitFor(8, TimeUnit.SECONDS)) {
                err.println("Timed out waiting for jcmd; target may disallow attach.");
                return 2;
            }
            byte[] bytes = reader.get(1, TimeUnit.SECONDS);
            String output = new String(bytes, StandardCharsets.UTF_8).trim();
            if (p.exitValue() != 0 || bytes.length > 16_384
                    || !output.startsWith(pid + ":") || output.length() <= pid.length() + 2) {
                err.println("Target JVM did not return a valid version; check permissions and JDK compatibility.");
                return 2;
            }
            if (json) {
                out.printf("{\"targetPid\":%s,\"source\":\"jcmd\",\"syncAi\":false,\"vmVersion\":\"%s\"}%n",
                        pid, esc(output.replace('\n', ' ').replace('\r', ' ')));
            } else {
                out.println("Diagnostic target : PID " + pid + " (jcmd)");
                out.println(output);
            }
            return 0;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            err.println("External JVM diagnostics interrupted.");
            return 2;
        } catch (Exception e) {
            err.println("External JVM diagnostics failed or attach is unavailable.");
            return 2;
        } finally {
            if (p != null) {
                if (p.isAlive()) p.destroyForcibly();
                try { p.getInputStream().close(); } catch (java.io.IOException ignored) {}
            }
        }
    }

    private static int handleScan(String[] args, boolean json, java.io.PrintStream out, java.io.PrintStream err) throws Exception {
        String file = optionValue(args, "--file", args.length >= 2 && !args[1].startsWith("--") ? args[1] : null);
        if (file == null || file.isBlank()) {
            err.println("Usage: openveyra scan --file <application.jar> [--osv-db <osv.json>] [--reviews <reviews.json>] [--target-jdk 8|11|17|21|25] [--json]");
            return 1;
        }
        String targetRaw = optionValue(args, "--target-jdk", null);
        long targetFlags = java.util.Arrays.stream(args).filter("--target-jdk"::equals).count();
        if (targetFlags > 1 || targetFlags == 1 && (targetRaw == null || !targetRaw.matches("8|11|17|21|25"))) {
            err.println("Supply a supported JDK major after --target-jdk.");
            return 2;
        }
        // Local operator-requested archive evidence is read-only, never arbitrary code execution.
        var audit = new org.openveyra.security.AuditLedger();
        var sentinel = new org.openveyra.security.SentinelEngine(audit, true);
        var now = java.time.Instant.now();
        var token = new org.openveyra.security.SentinelEngine.ScopedToken(java.util.UUID.randomUUID().toString(),
                "archive-diagnostics", java.util.Set.of(org.openveyra.security.SentinelEngine.Capability.READ_SBOM),
                now.plusSeconds(30), java.util.UUID.randomUUID().toString(), 1);
        if (!sentinel.authorize(token, org.openveyra.security.SentinelEngine.Capability.READ_SBOM, "local-archive", now).allowed()) {
            err.println("Archive diagnostics denied.");
            return 2;
        }
        SbomScanner.Bom bom = SbomScanner.scanJar(Path.of(file));
        var dependency = ArchiveDiagnostics.dependencies(bom);
        var migration = targetRaw == null ? null : ArchiveDiagnostics.migration(bom, Integer.parseInt(targetRaw));
        String osvDbPath = optionValue(args, "--osv-db", null);
        long dbFlags = java.util.Arrays.stream(args).filter("--osv-db"::equals).count();
        if (dbFlags > 1 || (dbFlags == 1 && (osvDbPath == null || osvDbPath.isBlank() || osvDbPath.startsWith("--")))) {
            err.println("Supply an offline advisory JSON file after --osv-db.");
            return 2;
        }
        String signature = optionValue(args, "--osv-signature", null);
        String trustedKey = optionValue(args, "--osv-key", null);
        boolean signed = false;
        var feedOptions = new java.util.HashSet<String>();
        for (String arg : args) {
            if (!arg.startsWith("--osv")) continue;
            if (!java.util.Set.of("--osv-db","--osv-signature","--osv-key").contains(arg) || !feedOptions.add(arg)) {
                err.println("Unknown or repeated offline advisory option.");
                return 2;
            }
            if (!arg.equals("--osv-db")) signed = true;
        }
        if (signed && (osvDbPath == null || signature == null || signature.isBlank() || signature.startsWith("--")
                || trustedKey == null || trustedKey.isBlank() || trustedKey.startsWith("--"))) {
            err.println("Signed feeds require --osv-db, --osv-signature and --osv-key.");
            return 2;
        }
        String reviewFile = optionValue(args, "--reviews", null);
        long reviewFlags = java.util.Arrays.stream(args).filter("--reviews"::equals).count();
        if (reviewFlags > 1 || reviewFlags == 1 && (osvDbPath == null || reviewFile == null
                || reviewFile.isBlank() || reviewFile.startsWith("--"))) {
            err.println("Supply one offline review JSON file after --reviews, with --osv-db.");
            return 2;
        }
        OfflineOsvScanner.Result result = null;
        String advisoryReview = "null";
        boolean reviewInputInvalid = false;
        if (osvDbPath != null) {
            try {
                result = signed
                        ? OfflineOsvScanner.signed(bom, Path.of(osvDbPath), Path.of(signature), Path.of(trustedKey))
                        : OfflineOsvScanner.scan(bom, Path.of(osvDbPath));
            } catch (java.io.IOException | IllegalArgumentException e) {
                err.println("Offline vulnerability scan refused: " + e.getMessage());
                return 2;
            }
        }
        boolean evaluated = result != null;
        if (evaluated) {
            var reviewDate = java.time.LocalDate.now(java.time.ZoneOffset.UTC);
            try {
                advisoryReview = AdvisoryReview.report(result, reviewFile == null ? null : Path.of(reviewFile), reviewDate, signed);
            } catch (java.io.IOException | IllegalArgumentException e) {
                err.println("Offline review annotations refused: " + e.getMessage());
                reviewInputInvalid = true;
                advisoryReview = AdvisoryReview.report(result, null, reviewDate, signed);
            }
        }
        List<String> findings = evaluated ? result.findings() : List.of();
        List<String> reviews = evaluated ? result.requiresReview() : List.of();
        boolean complete = evaluated && result.coverageComplete() && bom.warnings().isEmpty();
        String note = signed
                ? "Offline feed signature and validity interval verified against supplied key. Not proof of latest data, reachability or safety."
                : evaluated
                ? "Offline supplied dataset only; authenticity and currency not verified. Unmatched does not imply safe. Inventory is not runtime reachability."
                : "SBOM inventory only; no offline advisory dataset supplied. Zero findings does not mean zero vulnerabilities.";
        if (json) {
            out.printf("{\"sbomInventory\":%s,\"vulnerabilityScan\":{\"osvDatabaseLoaded\":%s,"
                            + "\"vulnerabilitiesEvaluated\":%s,\"format\":\"%s\",\"advisoryCount\":%d,"
                            + "\"knownCoordinates\":%d,\"unidentifiedComponents\":%d,\"coverageCompleteForSuppliedData\":%s,"
                            + "\"findingsCount\":%d,\"findings\":%s,\"requiresReviewCount\":%d,\"requiresReview\":%s,"
                            + "\"inventoryWarningCount\":%d,\"note\":\"%s\",\"reviewInputInvalid\":%s,\"advisoryReview\":%s},\"dependencyAnalysis\":{"
                            + "\"agent\":\"dependency-analysis\",\"knownCoordinates\":%d,\"unidentifiedComponents\":%d,"
                            + "\"versionConflictCount\":%d,\"conflictCoordinates\":%s,\"truncated\":%s},\"migrationAnalysis\":%s}%n",
                    bom.toCycloneDxJson(), evaluated, evaluated, evaluated ? result.format() : "none",
                    evaluated ? result.advisoryCount() : 0, evaluated ? result.knownCoordinates() : 0,
                    evaluated ? result.unidentifiedComponents() : 0, complete,
                    findings.size(), jsonStrings(findings), reviews.size(), jsonStrings(reviews), bom.warnings().size(), esc(note), reviewInputInvalid, advisoryReview,
                    dependency.knownCoordinates(), dependency.unidentifiedComponents(), dependency.conflicts(),
                    jsonStrings(dependency.conflictCoordinates()), dependency.truncated(), migrationJson(migration));
        } else {
            out.printf("SBOM inventory    : %s (%d components, %d dependency sets, %d scan warnings)%n",
                    file, bom.components().size(), bom.dependencies().size(), bom.warnings().size());
            out.printf("Vulnerability scan: evaluated=%s, findings=%d, requires review=%d, coverage complete=%s%n",
                    evaluated, findings.size(), reviews.size(), complete);
            if (evaluated) out.printf("Advisory dataset  : %s (%d active advisories, %d unidentified components)%n",
                    result.format(), result.advisoryCount(), result.unidentifiedComponents());
            findings.forEach(f -> out.println("  FINDING: " + f));
            reviews.forEach(r -> out.println("  REVIEW: " + r));
            out.println(note);
            if (evaluated) out.println("Advisory review (VEX status preview): " + advisoryReview);
            out.printf("Dependency analysis: known=%d unidentified=%d version conflicts=%d%n",
                    dependency.knownCoordinates(), dependency.unidentifiedComponents(), dependency.conflicts());
            dependency.conflictCoordinates().forEach(c -> out.println("  VERSION REVIEW: " + c));
            if (migration != null) {
                out.printf("Migration analysis : JDK %d, base class headers=%d newer=%d preview=%d versioned/module=%d invalid=%d (%s)%n",
                        migration.target(), migration.baseHeaders(), migration.newerHeaders(), migration.previewHeaders(),
                        migration.versionedOrModuleHeaders(), migration.invalidHeaders(), migration.outcome());
                out.println("Class header screening only; not API, linkage, multi-release, or execution compatibility proof.");
            }
        }
        if (!findings.isEmpty() || migration != null && migration.newerHeaders() > 0) return 3;
        return reviewInputInvalid || evaluated && !complete || migration != null && "manual-review-required".equals(migration.outcome()) ? 2 : 0;
    }

    private static String migrationJson(ArchiveDiagnostics.Migration m) {
        if (m == null) return "{\"evaluated\":false,\"note\":\"Supply --target-jdk for class header screening.\"}";
        return String.format(java.util.Locale.ROOT,
                "{\"agent\":\"java-migration\",\"evaluated\":true,\"targetJdk\":%d,\"baseHeaders\":%d,"
                + "\"newerHeaders\":%d,\"previewHeaders\":%d,\"versionedOrModuleHeaders\":%d,\"invalidHeaders\":%d,"
                + "\"highestBaseMajor\":%d,\"outcome\":\"%s\",\"compatibilityCertified\":false}",
                m.target(), m.baseHeaders(), m.newerHeaders(), m.previewHeaders(), m.versionedOrModuleHeaders(),
                m.invalidHeaders(), m.highestBaseMajor(), m.outcome());
    }

    private static String jsonStrings(List<String> values) {
        return values.stream().map(v -> "\"" + esc(v) + "\"")
                .collect(java.util.stream.Collectors.joining(",", "[", "]"));
    }

    private static int handleUpdate(String[] args, boolean json, java.io.PrintStream out, java.io.PrintStream err) throws Exception {
        if (args.length > 1 && java.util.Set.of("prepare-bundle","confirm-bundle","confirm-bundle-rollback").contains(args[1]))
            return BundleEvidence.maintenance(args, out, err, java.time.Clock.systemUTC());
        if (args.length > 1 && "inspect-bundle".equals(args[1]))
            return BundleEvidence.inspectPending(args, out, err, java.time.Clock.systemUTC());
        if (args.length > 1 && "verify-installed-bundle".equals(args[1]))
            return BundleEvidence.installed(args, out, err, java.time.Clock.systemUTC());
        if (args.length > 1 && "verify-bundle-pair".equals(args[1]))
            return BundleEvidence.run(args, out, err, java.time.Clock.systemUTC());
        if (args.length > 1 && "verify-pair".equals(args[1]))
            return OfflineUpdateCommand.verifyPair(args, out, err, java.time.Clock.systemUTC());
        if (args.length > 1 && "inspect-deb".equals(args[1])) return DebUpdateCommand.inspect(args, out, err);
        if (args.length > 1 && ("activate-deb".equals(args[1]) || "recover-deb".equals(args[1])))
            return DebUpdateCommand.run(args, out, err);
        if (args.length > 1 && "bundle-status".equals(args[1]))
            return WindowsMsi.bundleStatus(args, out, err);
        if (args.length > 1 && "inspect-msi".equals(args[1])) return MsiUpdateCommand.inspect(args, out, err);
        if (args.length > 1 && ("activate-msi".equals(args[1]) || "recover-msi".equals(args[1])))
            return MsiUpdateCommand.run(args, out, err);
        if (args.length > 1 && "state".equals(args[1])) return UpdateStateCommand.run(args, out, err);
        if (hasFlag(args, "--verify-signed")) return OfflineUpdateCommand.run(args, out, err, java.time.Clock.systemUTC());
        String verifyFile = optionValue(args, "--verify", null);
        if (verifyFile != null) {
            String expected = optionValue(args, "--sha256", null);
            boolean ok = JdkManager.verifySha256(Path.of(verifyFile), expected);
            if (json) {
                out.printf("{\"file\":\"%s\",\"verified\":%s,\"authenticated\":false}%n", esc(Path.of(verifyFile).getFileName().toString()), ok);
            } else {
                out.println(ok ? "OK: SHA-256 integrity verified (not an authenticated signature)" : "MISMATCH: verification failed");
            }
            return ok ? 0 : 2;
        }
        if (args.length != 1 && !(args.length == 2 && "--json".equals(args[1]))) {
            err.println("Invalid update arguments; see --help.");
            return 2;
        }
        if (json) {
            out.println("{\"mode\":\"offline-capable\",\"unsignedUpdatesRejected\":true,\"networkCallMade\":false,\"signedVerificationAvailable\":true,\"activationAvailable\":false}");
        } else {
            out.println("Update mode : offline signature verification and staging; no activation or network call");
        }
        return 0;
    }

    private static int handleDoctor(JdkManager manager, boolean json, java.io.PrintStream out) throws Exception {
        RuntimeIdentity.Info info = RuntimeIdentity.detect(VERSION);
        List<JdkManager.JdkInstallation> jdks = manager.discover(JdkManager.defaultSearchRoots());
        Path base = RuntimeIdentity.resolveInstallBase();
        StudioAssets studio = StudioAssets.inspect(base);
        boolean launcher = appToolBundled(info, base, "java");
        boolean compiler = appToolBundled(info, base, "javac");
        boolean appBundled = launcher && compiler;
        boolean managementBundled = managementRuntimeBundled(base);
        String health = packageHealth(info, launcher, compiler, managementBundled, studio);
        boolean complete = "OK".equals(health);
        if (json) {
            out.printf("{\"healthy\":%s,\"qualificationStatus\":\"%s\",\"appJdkPresent\":%s,\"appJdkVersion\":\"%s\","
                            + "\"mgmtRuntimeVersion\":\"%s\",\"studioBundled\":%s,\"studioAssetsReady\":%s,\"appJdkBundled\":%s,"
                            + "\"appCompilerBundled\":%s,\"managementRuntimeBundled\":%s,\"healthReason\":\"%s\",\"discoveredJdks\":%d,\"externalDepsRequired\":%s}%n",
                    complete, esc(info.qualificationStatus()), info.appJdkPresent(), esc(info.appJdkVersion()),
                    esc(info.mgmtRuntimeVersion()), studio != StudioAssets.MISSING, studio == StudioAssets.READY,
                    appBundled, compiler, managementBundled, health, jdks.size(), !managementBundled);
        } else {
            out.println("Doctor health      : " + health);
            out.println("App JDK bundled    : " + appBundled + " (" + info.appJdkVersion() + ")");
            out.println("Compiler bundled   : " + compiler);
            out.println("Mgmt runtime       : " + info.mgmtRuntimeVersion() + " (bundled=" + managementBundled + ")");
            out.println("Studio assets      : " + studio);
            out.println("Discovered JDKs    : " + jdks.size());
            out.println("External Java runtime required: " + !managementBundled);
        }
        return complete ? 0 : 2;
    }

    static boolean studioBundled(Path base) {
        // Preserve stop and private rotation when an index remains but a startup asset is missing.
        return StudioAssets.inspect(base) != StudioAssets.MISSING;
    }

    static boolean appJdkBundled(RuntimeIdentity.Info info, Path base) {
        return appToolBundled(info, base, "java") && appToolBundled(info, base, "javac");
    }

    // Check layout only. Do not launch the compiler or fall back to PATH.
    private static boolean appToolBundled(RuntimeIdentity.Info info, Path base, String tool) {
        if (!info.appJdkPresent()) return false;
        try {
            Path root = base.toRealPath();
            Path home = Path.of(info.appJdkLocation()).toRealPath();
            boolean windows = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).startsWith("windows");
            Path binary = home.resolve("bin").resolve(windows ? tool + ".exe" : tool);
            return !home.equals(root) && home.startsWith(root) && binary.toRealPath().equals(binary)
                    && Files.isRegularFile(binary, java.nio.file.LinkOption.NOFOLLOW_LINKS)
                    && Files.size(binary) > 0 && Files.isExecutable(binary);
        } catch (java.io.IOException | RuntimeException e) {
            return false;
        }
    }

    static boolean managementRuntimeBundled(Path base) {
        try {
            Path root = base.toRealPath();
            Path actual = Path.of(System.getProperty("java.home")).toRealPath();
            for (String directory : List.of("runtime", "mgmt-runtime")) {
                Path expected = base.resolve(directory);
                if (Files.isDirectory(expected) && actual.equals(expected.toRealPath())
                        && actual.startsWith(root) && !actual.equals(root) && Runtime.version().feature() >= 17) return true;
            }
        } catch (java.io.IOException | RuntimeException ignored) {
        }
        return false;
    }

    // Studio is a runtime operation. Keep the pre-existing runtime checks
    // independent of compiler health so a missing javac cannot block a stop
    // or private token rotation. Never infer runtime readiness from a single
    // diagnostic reason; another component may be missing at the same time.
    static boolean studioRuntimeReady(RuntimeIdentity.Info info, Path base) {
        return info.appJdkUsable() && appToolBundled(info, base, "java")
                && managementRuntimeBundled(base) && studioBundled(base);
    }

    static String packageHealth(RuntimeIdentity.Info info, Path base) {
        return packageHealth(info, appToolBundled(info, base, "java"), appToolBundled(info, base, "javac"),
                managementRuntimeBundled(base), StudioAssets.inspect(base));
    }

    private static String packageHealth(RuntimeIdentity.Info info, boolean launcher, boolean compiler,
                                        boolean management, StudioAssets studio) {
        if (!info.appJdkUsable()) return info.appJdkHealth();
        if (!launcher) return "APP_JDK_NOT_BUNDLED";
        if (!compiler) return "APP_COMPILER_NOT_BUNDLED";
        if (!management) return "MANAGEMENT_RUNTIME_NOT_BUNDLED";
        if (studio == StudioAssets.MISSING) return "STUDIO_NOT_BUNDLED";
        if (studio != StudioAssets.READY) return "STUDIO_ASSETS_INCOMPLETE";
        return "OK";
    }

    private static int handleManage(JdkManager manager, String[] args, boolean json, java.io.PrintStream out, java.io.PrintStream err) throws Exception {
        if (args.length < 2) {
            err.println("Usage: openveyra manage <recovery|license|jdk|ai|flow> [options]");
            return 1;
        }
        String[] shifted = java.util.Arrays.copyOfRange(args, 1, args.length);
        return switch (shifted[0]) {
            case "recovery" -> handleRecovery(shifted, json, out, err);
            case "license" -> handleLicense(json, out);
            case "jdk" -> handleAdvancedJdk(manager, shifted, out, err);
            case "ai" -> handleLocalMaintenance(shifted, "--openveyra-local-ai", err);
            case "flow" -> handleLocalMaintenance(shifted, "--openveyra-local-flow", err);
            default -> {
                err.println("Unknown manage subcommand: " + shifted[0]);
                yield 1;
            }
        };
    }

    private static int handleLocalMaintenance(String[] args, String mode, java.io.PrintStream err) {
        try {
            Path base = RuntimeIdentity.resolveInstallBase().toRealPath();
            if (!managementRuntimeBundled(base)) {
                err.println("This operation requires the installed management runtime.");
                return 2;
            }
            Path jar = base.resolve("bin/openveyra-enterprise.jar").toRealPath();
            if (!jar.startsWith(base) || !Files.isRegularFile(jar)) return 2;
            String executable = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("win")
                    ? "java.exe" : "java";
            Path javaBinary = Path.of(System.getProperty("java.home"), "bin", executable).toRealPath();
            if (!javaBinary.startsWith(base)) return 2;
            var command = new java.util.ArrayList<String>();
            command.add(javaBinary.toString());
            command.add("-jar");
            command.add(jar.toString());
            command.add(mode);
            command.addAll(java.util.Arrays.asList(args).subList(1, args.length));
            // Secrets are requested by the child JVM directly from the console,
            // with echo disabled; never accept passwords in process arguments.
            return new ProcessBuilder(command).inheritIO().start().waitFor();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return 2;
        } catch (Exception e) {
            err.println("Installed maintenance command unavailable.");
            return 2;
        }
    }

    private static int handleAdvancedJdk(JdkManager manager, String[] args, java.io.PrintStream out, java.io.PrintStream err) throws Exception {
        String sub = args.length >= 2 ? args[1] : "discover";
        return switch (sub) {
            case "list", "discover" -> {
                for (JdkManager.JdkInstallation j : manager.discover(JdkManager.defaultSearchRoots())) {
                    out.printf("%s\tmajor=%d\tdefault=%s\t%s%n", j.version(), j.major(), j.isDefault(), j.home());
                }
                yield 0;
            }
            case "select-installed", "rollback-installed" -> {
                boolean rollback = sub.equals("rollback-installed");
                int pos = rollback ? 2 : 3;
                if (args.length != pos && (args.length != pos+2 || !args[pos].equals("--root")
                        || args[pos+1].isBlank() || args[pos+1].startsWith("--")))
                    throw new IllegalArgumentException("Specify an installed version and/or --root <trusted-dir>");
                var roots = args.length == pos ? JdkManager.defaultSearchRoots() : List.of(Path.of(args[pos+1]));
                String version = rollback ? manager.rollbackInstalled(roots) : manager.selectInstalled(args[2], roots);
                out.println("Selected application JDK " + version + " for this user; project pins take precedence.");
                yield 0;
            }
            case "verify-selection" -> verifyJdkSelection(manager,args,out,err);
            case "home", "run", "explain", "pin-installed" -> {
                boolean pinInstalled = sub.equals("pin-installed");
                if (pinInstalled && args.length < 3)
                    throw new IllegalArgumentException("Specify an installed JDK version");
                Path project = Path.of(".");
                Path root = null;
                boolean projectSpecified = false, asJson = false;
                int i = pinInstalled ? 3 : 2;
                for (; i < args.length && !args[i].equals("--"); i++) {
                    String flag = args[i];
                    if (sub.equals("explain") && flag.equals("--json") && !asJson) { asJson = true; continue; }
                    if (i + 1 >= args.length || args[i + 1].startsWith("--") || args[i+1].isBlank())
                        throw new IllegalArgumentException("Missing JDK option value");
                    if (flag.equals("--project") && !projectSpecified) {
                        project = Path.of(args[++i]);
                        projectSpecified = true;
                    } else if (flag.equals("--root") && root == null) root = Path.of(args[++i]);
                    else throw new IllegalArgumentException("Unknown or duplicate JDK option");
                }
                List<Path> roots = root == null ? JdkManager.defaultSearchRoots() : List.of(root);
                if (pinInstalled) {
                    if (i != args.length) throw new IllegalArgumentException("Unexpected pin-installed arguments");
                    String version = manager.pinInstalled(project, args[2], roots);
                    out.println("Pinned project to application JDK " + version);
                    yield 0;
                }
                if (sub.equals("explain")) {
                    if (i != args.length) throw new IllegalArgumentException("Unexpected explain arguments");
                    var info = manager.explain(project, roots);
                    if (asJson) {
                        var candidates = new java.util.StringJoiner(",", "[", "]");
                        for (var j : info.candidates()) candidates.add("\"" + esc(j.home().toString()) + "\"");
                        out.printf("{\"source\":\"%s\",\"version\":\"%s\",\"resolution\":\"%s\","
                                + "\"pin\":%s,\"previousDefault\":%s,\"candidates\":%s}%n",
                                info.source(), info.version(), info.resolution(),
                                info.pin() == null ? "null" : "\"" + esc(info.pin().toString()) + "\"",
                                info.previousDefault() == null ? "null" : "\"" + info.previousDefault() + "\"", candidates);
                    } else {
                        out.println("Preference: " + info.version() + " (" + info.source() + ")");
                        if (info.pin() != null) out.println("Pin file: " + info.pin());
                        out.println("Resolution: " + info.resolution());
                        for (var j : info.candidates()) out.println("  " + j.home());
                        if (info.previousDefault() != null) out.println("Previous default: " + info.previousDefault());
                    }
                    yield info.candidates().size() == 1 ? 0 : 2;
                }
                if (sub.equals("home")) {
                    if (i != args.length) throw new IllegalArgumentException("Unexpected java arguments");
                    out.println(manager.resolveInstallation(project, roots).home());
                    yield 0;
                }
                if (i == args.length || i + 1 == args.length)
                    throw new IllegalArgumentException("Use jdk run -- <java arguments>");
                yield manager.runJava(project, roots, java.util.Arrays.asList(args).subList(i + 1, args.length));
            }
            case "verify" -> {
                if (args.length != 5 || !args[3].equals("--sha256"))
                    throw new IllegalArgumentException("Use jdk verify <file> --sha256 <digest>");
                boolean verified = JdkManager.verifySha256(Path.of(args[2]), args[4]);
                out.println(verified ? "SHA-256 integrity verified (not publisher authentication)" : "SHA-256 verification failed");
                yield verified ? 0 : 2;
            }
            case "active" -> {
                out.println(manager.resolveEffectiveVersion(args.length >= 3 ? Path.of(args[2]) : Path.of(".")));
                yield 0;
            }
            case "use" -> {
                manager.setActiveDefault(args[2]);
                out.println("Active default JDK set to " + args[2]);
                yield 0;
            }
            case "pin" -> {
                manager.pinProject(args.length >= 4 ? Path.of(args[3]) : Path.of("."), args[2]);
                out.println("Pinned to JDK " + args[2]);
                yield 0;
            }
            case "rollback" -> {
                out.println("Rolled back active JDK to " + manager.rollbackDefault());
                yield 0;
            }
            default -> throw new IllegalArgumentException("Unknown jdk subcommand: " + sub);
        };
    }

    private static int verifyJdkSelection(JdkManager manager,String[] args,java.io.PrintStream out,
                                          java.io.PrintStream err) {
        try {
            Path project=Path.of(".");
            Path root=null;
            String digest=null;
            boolean projectSpecified=false,json=false;
            for (int i=2;i<args.length;i++) {
                String flag=args[i];
                if ("--json".equals(flag) && !json) { json=true; continue; }
                if (i+1>=args.length || args[i+1].isBlank() || args[i+1].startsWith("--"))
                    throw new IllegalArgumentException();
                String value=args[++i];
                if ("--project".equals(flag)&&!projectSpecified) { project=Path.of(value); projectSpecified=true; }
                else if ("--root".equals(flag)&&root==null) root=Path.of(value);
                else if ("--sha256".equals(flag)&&digest==null) digest=value;
                else throw new IllegalArgumentException();
            }
            if (digest==null || !digest.matches("(?i)[0-9a-f]{64}")) throw new IllegalArgumentException();
            var result=manager.verifySelection(project,root==null ? JdkManager.defaultSearchRoots() : List.of(root),digest);
            if (json) out.printf(java.util.Locale.ROOT,"{\"schemaVersion\":1,\"kind\":\"openveyra-jdk-integrity\",\"source\":\"%s\","
                            + "\"requestedVersion\":\"%s\",\"resolution\":\"%s\",\"matches\":%d,"
                            + "\"selectedVersion\":%s,\"major\":%s,\"result\":\"%s\"}%n",
                    result.source(),result.requestedVersion(),result.resolution(),result.matches(),
                    result.selectedVersion()==null?"null":"\""+result.selectedVersion()+"\"",
                    result.major()==null?"null":result.major().toString(),result.result());
            else out.println("Selected launcher integrity: "+result.result()+". Selected launcher not executed; not publisher authentication.");
            return !out.checkError() && "MATCH".equals(result.result()) ? 0 : 2;
        } catch (Exception denied) {
            err.println("JDK selection integrity review refused. Check the trusted digest, project and installation.");
            return 2;
        }
    }

    private static int handleRecovery(String[] args, boolean json, java.io.PrintStream out, java.io.PrintStream err) throws Exception {
        String sub = args.length >= 2 ? args[1] : "";
        if (java.util.Set.of("config-backup","config-verify","config-restore","config-change-passphrase").contains(sub))
            return handleLocalMaintenance(args, "--openveyra-local-recovery", err);
        if (java.util.Set.of("h2-backup", "h2-restore", "h2-upgrade-copy", "h2-verify", "h2-check", "change-passphrase").contains(sub))
            return handleLocalMaintenance(args, "--openveyra-local-recovery", err);
        String dir = optionValue(args, "--dir", null);
        if ("snapshot".equals(sub) && dir != null) {
            String filesArg = optionValue(args, "--files", null);
            if (filesArg == null || filesArg.isBlank()) {
                err.println("Usage: openveyra manage recovery snapshot --dir <snapshotDir> --files <f1,f2,...>");
                return 1;
            }
            List<Path> files = java.util.Arrays.stream(filesArg.split(","))
                    .map(String::trim).filter(s -> !s.isEmpty()).map(Path::of).toList();
            var manifest = org.openveyra.security.RecoveryManager.createSnapshot(Path.of(dir), files);
            if (json) {
                out.printf("{\"action\":\"snapshot\",\"files\":%d,\"dir\":\"%s\"}%n", manifest.size(), esc(Path.of(dir).getFileName().toString()));
            } else {
                out.printf("Snapshot created (%d files) in %s%n", manifest.size(), dir);
            }
            return 0;
        }
        if ("verify".equals(sub) && dir != null) {
            boolean ok = org.openveyra.security.RecoveryManager.verifySnapshot(Path.of(dir));
            if (json) {
                out.printf("{\"action\":\"verify\",\"verified\":%s}%n", ok);
            } else {
                out.println(ok ? "OK: snapshot integrity verified" : "FAILED: snapshot verification failed");
            }
            return ok ? 0 : 2;
        }
        if ("restore".equals(sub) && dir != null) {
            String target = optionValue(args, "--target", null);
            if (target == null || target.isBlank()) {
                err.println("Usage: openveyra manage recovery restore --dir <snapshotDir> --target <targetDir>");
                return 1;
            }
            org.openveyra.security.RecoveryManager.restoreSnapshot(Path.of(dir), Path.of(target));
            if (json) {
                out.printf("{\"action\":\"restore\",\"restored\":true,\"target\":\"%s\"}%n", esc(Path.of(target).getFileName().toString()));
            } else {
                out.println("Snapshot restored to " + target);
            }
            return 0;
        }
        err.println("Authenticated configuration: config-backup, config-verify, config-restore, config-change-passphrase");
        err.println("Usage: openveyra manage recovery <snapshot|verify|restore> --dir <path> [--files <list>|--target <path>]; or h2-backup, h2-verify, h2-check, h2-restore, h2-upgrade-copy, change-passphrase");
        return 1;
    }

    private static int handleLicense(boolean json, java.io.PrintStream out) {
        var verifier = new org.openveyra.security.OfflineLicenseVerifier(null, java.util.Set.of());
        var st = verifier.evaluate(null, java.time.Instant.now(), null);
        if (json) {
            out.printf("{\"edition\":\"Community\",\"enterpriseActive\":%s,\"standardJvmAllowed\":%s,\"essentialSecurityAllowed\":%s,\"auditReadAllowed\":%s}%n",
                    st.enterpriseActive(), st.standardJvmAllowed(), st.essentialSecurityAllowed(), st.auditReadAllowed());
        } else {
            out.println("Edition            : Community (free commercial Java usage)");
            out.println("Enterprise active  : " + st.enterpriseActive());
            out.println("Standard JVM       : allowed");
            out.println("Essential security : allowed");
        }
        return 0;
    }

    private static boolean hasFlag(String[] args, String flag) {
        for (String a : args) {
            if (flag.equals(a)) return true;
        }
        return false;
    }

    private static String optionValue(String[] args, String flag, String fallback) {
        for (int i = 0; i < args.length - 1; i++) {
            if (flag.equals(args[i])) return args[i + 1];
        }
        return fallback;
    }

    private static String esc(String s) {
        return s == null ? "" : SbomScanner.esc(s);
    }
}
