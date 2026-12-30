package org.openveyra.cli;

import java.nio.file.Path;
import java.util.List;

/**
 * Unified pure-Java CLI entrypoint for OpenVeyra standalone installs (zero Python required).
 */
public final class OpenVeyraCli {
    private OpenVeyraCli() {}

    public static void main(String[] args) throws Exception {
        if (args.length == 0 || args[0].equals("--help") || args[0].equals("-h")) {
            System.out.println("OpenVeyra CLI");
            System.out.println("  jdk discover");
            System.out.println("  jdk active [project-dir]");
            System.out.println("  jdk use <version>");
            System.out.println("  jdk pin <version> [project-dir]");
            System.out.println("  jdk rollback");
            System.out.println("  jdk verify <file> <expected-sha256>");
            System.out.println("  sbom <jar-path>");
            return;
        }
        Path stateDir = Path.of(System.getProperty("user.home"), ".openveyra");
        JdkManager manager = new JdkManager(stateDir);
        switch (args[0]) {
            case "jdk" -> handleJdk(manager, args);
            case "sbom" -> {
                if (args.length < 2) throw new IllegalArgumentException("Usage: sbom <jar-path>");
                System.out.println(SbomScanner.scanJar(Path.of(args[1])).toCycloneDxJson());
            }
            default -> throw new IllegalArgumentException("Unknown command: " + args[0]);
        }
    }

    private static void handleJdk(JdkManager manager, String[] args) throws Exception {
        String sub = args.length >= 2 ? args[1] : "discover";
        switch (sub) {
            case "discover" -> {
                List<JdkManager.JdkInstallation> jdks = manager.discover(JdkManager.defaultSearchRoots());
                for (JdkManager.JdkInstallation j : jdks) {
                    System.out.printf("%s\tmajor=%d\tdefault=%s\t%s%n", j.version(), j.major(), j.isDefault(), j.home());
                }
            }
            case "active" -> {
                Path dir = args.length >= 3 ? Path.of(args[2]) : Path.of(".");
                System.out.println(manager.resolveEffectiveVersion(dir));
            }
            case "use" -> {
                if (args.length < 3) throw new IllegalArgumentException("Usage: jdk use <version>");
                manager.setActiveDefault(args[2]);
                System.out.println("Active default JDK set to " + args[2]);
            }
            case "pin" -> {
                if (args.length < 3) throw new IllegalArgumentException("Usage: jdk pin <version> [project-dir]");
                Path dir = args.length >= 4 ? Path.of(args[3]) : Path.of(".");
                manager.pinProject(dir, args[2]);
                System.out.println("Pinned " + dir.toAbsolutePath().normalize() + " to JDK " + args[2]);
            }
            case "rollback" -> System.out.println("Rolled back active JDK to " + manager.rollbackDefault());
            case "verify" -> {
                if (args.length < 4) throw new IllegalArgumentException("Usage: jdk verify <file> <expected-sha256>");
                boolean ok = JdkManager.verifySha256(Path.of(args[2]), args[3]);
                System.out.println(ok ? "OK" : "SHA256 MISMATCH");
                if (!ok) System.exit(2);
            }
            default -> throw new IllegalArgumentException("Unknown jdk subcommand: " + sub);
        }
    }
}
