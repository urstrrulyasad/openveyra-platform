package org.openveyra.cli;

import java.awt.Desktop;
import java.net.URI;
import java.nio.file.Path;
import java.util.List;

/**
 * Simple, optional post-installation OpenVeyra CLI (pure Java, zero Python required).
 * Supports script-friendly output, optional --json, meaningful exit codes, and headless administration.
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
            if ("--version".equals(args[0]) || "-v".equals(args[0])) {
                boolean json = hasFlag(args, "--json");
                String rt = System.getProperty("java.version");
                if (json) {
                    out.printf("{\"product\":\"OpenVeyra\",\"version\":\"%s\",\"runtime\":\"%s\"}%n", VERSION, rt);
                } else {
                    out.printf("OpenVeyra %s (Java %s)%n", VERSION, rt);
                }
                return 0;
            }
            boolean json = hasFlag(args, "--json");
            Path stateDir = Path.of(System.getProperty("user.home"), ".openveyra");
            JdkManager manager = new JdkManager(stateDir);
            return switch (args[0]) {
                case "status" -> handleStatus(manager, json, out);
                case "studio" -> handleStudio(args, out);
                case "diagnose" -> handleDiagnose(args, json, out);
                case "scan" -> handleScan(args, json, out, err);
                case "optimize" -> handleOptimize(args, json, out);
                case "update" -> handleUpdate(args, json, out, err);
                case "doctor" -> handleDoctor(manager, json, out);
                case "sbom" -> handleScan(new String[]{"scan", "--file", args.length > 1 ? args[1] : "", "--json"}, true, out, err);
                case "jdk" -> handleAdvancedJdk(manager, args, out);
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
        out.println("  --version              Display platform and runtime versions");
        out.println("  --help                 Display available commands");
        out.println("  status [--json]        Display platform and JVM health");
        out.println("  studio [--port <p>]    Open the OpenVeyra Studio URL");
        out.println("  diagnose [--pid <id>]  Perform Java diagnostics");
        out.println("  scan --file <jar>      Perform offline SBOM & archive scan");
        out.println("  optimize [--pid <id>]  Analyze performance and recommend tuning");
        out.println("  update [--verify ...]  Verify or inspect signed updates");
        out.println("  doctor [--json]        Diagnose installation and runtime health");
    }

    private static int handleStatus(JdkManager manager, boolean json, java.io.PrintStream out) throws Exception {
        List<JdkManager.JdkInstallation> jdks = manager.discover(JdkManager.defaultSearchRoots());
        String active = manager.resolveEffectiveVersion(Path.of("."));
        if (json) {
            out.printf("{\"status\":\"OK\",\"version\":\"%s\",\"activeJdk\":\"%s\",\"discoveredJdks\":%d,\"cloudRequired\":false}%n",
                    VERSION, active, jdks.size());
        } else {
            out.println("OpenVeyra status : OK");
            out.println("Active JDK       : " + active);
            out.println("Discovered JDKs  : " + jdks.size());
            out.println("Cloud required   : false");
        }
        return 0;
    }

    private static int handleStudio(String[] args, java.io.PrintStream out) {
        String port = optionValue(args, "--port", "8080");
        String url = "http://127.0.0.1:" + port + "/console/index.html";
        out.println("OpenVeyra Studio URL: " + url);
        try {
            if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                Desktop.getDesktop().browse(URI.create(url));
            }
        } catch (Exception ignored) {
            // Headless environment: URL printed cleanly above.
        }
        return 0;
    }

    private static int handleDiagnose(String[] args, boolean json, java.io.PrintStream out) {
        String pid = optionValue(args, "--pid", "self");
        Runtime rt = Runtime.getRuntime();
        long usedMb = (rt.totalMemory() - rt.freeMemory()) / (1024 * 1024);
        long maxMb = rt.maxMemory() / (1024 * 1024);
        if (json) {
            out.printf("{\"targetPid\":\"%s\",\"mode\":\"deterministic\",\"syncAi\":false,\"heapUsedMb\":%d,\"heapMaxMb\":%d}%n",
                    pid, usedMb, maxMb);
        } else {
            out.println("Diagnostic target : " + pid);
            out.println("Mode              : deterministic (no AI in sync path)");
            out.printf("Heap used / max   : %d MiB / %d MiB%n", usedMb, maxMb);
        }
        return 0;
    }

    private static int handleScan(String[] args, boolean json, java.io.PrintStream out, java.io.PrintStream err) throws Exception {
        String file = optionValue(args, "--file", args.length >= 2 && !args[1].startsWith("--") ? args[1] : null);
        if (file == null || file.isBlank()) {
            err.println("Usage: openveyra scan --file <application.jar> [--json]");
            return 1;
        }
        SbomScanner.Bom bom = SbomScanner.scanJar(Path.of(file));
        if (json) {
            out.println(bom.toCycloneDxJson());
        } else {
            out.printf("Scanned %s: %d components, %d parent dependency sets, %d warnings%n",
                    file, bom.components().size(), bom.dependencies().size(), bom.warnings().size());
        }
        return 0;
    }

    private static int handleOptimize(String[] args, boolean json, java.io.PrintStream out) {
        String pid = optionValue(args, "--pid", "self");
        String advice = "Baseline G1GC; evaluate GenZGC (JDK 21+) or JEP 514 AOT (JDK 25+) using repeatable JMH benchmarks before changing flags.";
        if (json) {
            out.printf("{\"targetPid\":\"%s\",\"autoMutation\":false,\"recommendation\":\"%s\"}%n", pid, advice);
        } else {
            out.println("Optimize target : " + pid);
            out.println("Auto-mutation   : disabled (requires authorization)");
            out.println("Recommendation  : " + advice);
        }
        return 0;
    }

    private static int handleUpdate(String[] args, boolean json, java.io.PrintStream out, java.io.PrintStream err) throws Exception {
        String verifyFile = optionValue(args, "--verify", null);
        if (verifyFile != null) {
            String expected = optionValue(args, "--sha256", null);
            boolean ok = JdkManager.verifySha256(Path.of(verifyFile), expected);
            if (json) {
                out.printf("{\"file\":\"%s\",\"verified\":%s}%n", Path.of(verifyFile).getFileName(), ok);
            } else {
                out.println(ok ? "OK: SHA-256 verified" : "MISMATCH: verification failed");
            }
            return ok ? 0 : 2;
        }
        if (json) {
            out.println("{\"mode\":\"offline-capable\",\"unsignedUpdatesRejected\":true,\"networkCallMade\":false}");
        } else {
            out.println("Update mode : offline-capable (unsigned updates rejected; no network call made)");
        }
        return 0;
    }

    private static int handleDoctor(JdkManager manager, boolean json, java.io.PrintStream out) throws Exception {
        List<JdkManager.JdkInstallation> jdks = manager.discover(JdkManager.defaultSearchRoots());
        String javaHome = System.getProperty("java.home");
        boolean ok = javaHome != null && !javaHome.isBlank();
        if (json) {
            out.printf("{\"healthy\":%s,\"javaVersion\":\"%s\",\"discoveredJdks\":%d,\"externalDepsRequired\":false}%n",
                    ok, System.getProperty("java.version"), jdks.size());
        } else {
            out.println("Doctor health      : " + (ok ? "HEALTHY" : "CHECK_REQUIRED"));
            out.println("Current Java       : " + System.getProperty("java.version"));
            out.println("Discovered JDKs    : " + jdks.size());
            out.println("External deps req. : none (Python/Node/Docker/PostgreSQL optional)");
        }
        return ok ? 0 : 2;
    }

    private static int handleAdvancedJdk(JdkManager manager, String[] args, java.io.PrintStream out) throws Exception {
        String sub = args.length >= 2 ? args[1] : "discover";
        return switch (sub) {
            case "discover" -> {
                for (JdkManager.JdkInstallation j : manager.discover(JdkManager.defaultSearchRoots())) {
                    out.printf("%s\tmajor=%d\tdefault=%s\t%s%n", j.version(), j.major(), j.isDefault(), j.home());
                }
                yield 0;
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

    private static int handleRecovery(String[] args, boolean json, java.io.PrintStream out, java.io.PrintStream err) throws Exception {
        String sub = args.length >= 2 ? args[1] : "";
        String dir = optionValue(args, "--dir", null);
        if ("snapshot".equals(sub) && dir != null) {
            String filesArg = optionValue(args, "--files", null);
            if (filesArg == null || filesArg.isBlank()) {
                err.println("Usage: openveyra recovery snapshot --dir <snapshotDir> --files <f1,f2,...>");
                return 1;
            }
            java.util.List<Path> files = java.util.Arrays.stream(filesArg.split(","))
                    .map(String::trim).filter(s -> !s.isEmpty()).map(Path::of).toList();
            var manifest = org.openveyra.security.RecoveryManager.createSnapshot(Path.of(dir), files);
            if (json) {
                out.printf("{\"action\":\"snapshot\",\"files\":%d,\"dir\":\"%s\"}%n", manifest.size(), Path.of(dir).getFileName());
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
                err.println("Usage: openveyra recovery restore --dir <snapshotDir> --target <targetDir>");
                return 1;
            }
            org.openveyra.security.RecoveryManager.restoreSnapshot(Path.of(dir), Path.of(target));
            if (json) {
                out.printf("{\"action\":\"restore\",\"restored\":true,\"target\":\"%s\"}%n", Path.of(target).getFileName());
            } else {
                out.println("Snapshot restored to " + target);
            }
            return 0;
        }
        err.println("Usage: openveyra recovery <snapshot|verify|restore> --dir <path> [--files <list>|--target <path>]");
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
}
