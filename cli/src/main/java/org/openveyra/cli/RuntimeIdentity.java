package org.openveyra.cli;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Properties;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Probes actual on-disk runtime identity for an OpenVeyra installation.
 * NEVER infers the bundled application JDK version from directory names, package names,
 * registry configs, or {@code activeJdk}; verifies the actual {@code app-jdk/bin/java} binary.
 */
public final class RuntimeIdentity {
    public record Info(
            String platformVersion,
            String selectedJdkMajor,
            boolean appJdkPresent,
            String appJdkVersion,
            String appJdkVendor,
            String appJdkLocation,
            String mgmtRuntimeVersion,
            String mgmtRuntimeVendor,
            String buildMode,
            String qualificationStatus
    ) {
        /** Runtime health is based on a successful executable probe, never release-file metadata. */
        public String appJdkHealth() {
            if (!appJdkPresent) return "INCOMPLETE_DEV_PACKAGE";
            if ("UNKNOWN".equals(appJdkVersion)) return "APP_JDK_PROBE_FAILED";
            if (!selectedJdkMajor.matches("8|11|17|21|25")) return "APP_JDK_SELECTION_INVALID";
            try {
                return JdkManager.parseMajor(appJdkVersion) == Integer.parseInt(selectedJdkMajor)
                        ? "OK" : "APP_JDK_VERSION_MISMATCH";
            } catch (NumberFormatException e) {
                return "APP_JDK_PROBE_FAILED";
            }
        }

        public boolean appJdkUsable() {
            return "OK".equals(appJdkHealth());
        }

        public String toJson() {
            return String.format(
                    "{\"product\":\"OpenVeyra\",\"platformVersion\":\"%s\",\"selectedJdkMajor\":\"%s\","
                            + "\"appJdkPresent\":%s,\"appJdkUsable\":%s,\"appJdkHealth\":\"%s\",\"appJdkVersion\":\"%s\",\"appJdkVendor\":\"%s\","
                            + "\"appJdkLocation\":\"%s\",\"mgmtRuntimeVersion\":\"%s\",\"mgmtRuntimeVendor\":\"%s\","
                            + "\"buildMode\":\"%s\",\"qualificationStatus\":\"%s\"}",
                    esc(platformVersion), esc(selectedJdkMajor), appJdkPresent, appJdkUsable(), appJdkHealth(),
                    esc(appJdkVersion), esc(appJdkVendor), esc(appJdkLocation),
                    esc(mgmtRuntimeVersion), esc(mgmtRuntimeVendor),
                    esc(buildMode), esc(qualificationStatus)
            );
        }

        private static String esc(String s) {
            if (s == null) return "";
            return s.replace("\\", "\\\\").replace("\"", "\\\"");
        }
    }

    private static final Pattern VERSION_PATTERN = Pattern.compile("version\\s+\"([^\"]+)\"");

    private RuntimeIdentity() {}

    public static Info detect(String platformVersion) {
        return detect(platformVersion, resolveInstallBase(), RuntimeIdentity::probeJavaVersion);
    }

    static Info detect(String platformVersion, Path baseDir, Function<Path, String> probe) {
        Path propsFile = baseDir.resolve("openveyra-runtime.properties");
        Properties props = new Properties();
        if (Files.isRegularFile(propsFile)) {
            try (InputStream in = Files.newInputStream(propsFile)) {
                props.load(in);
            } catch (IOException ignored) {
                // Handled below as incomplete/unverified metadata.
            }
        }
        String selectedMajor = props.getProperty("selectedJdkMajor", "unspecified");
        String buildMode = props.getProperty("buildMode", "source-checkout");
        String appJdkRel = props.getProperty("appJdkDir", "app-jdk");
        Path appJdkDir = baseDir.resolve(appJdkRel).toAbsolutePath().normalize();
        Path javaBin = appJdkDir.resolve("bin").resolve(isWindows() ? "java.exe" : "java");

        boolean appJdkPresent = Files.isRegularFile(javaBin);
        String appJdkVersion = "MISSING";
        String appJdkVendor = "MISSING";
        String appJdkLocation = appJdkPresent ? appJdkDir.toString() : "MISSING";

        String mgmtVersion = System.getProperty("java.version", "UNKNOWN");
        String mgmtVendor = System.getProperty("java.vendor", "UNKNOWN");
        if (appJdkPresent) {
            appJdkVersion = "UNKNOWN";
            appJdkVendor = "UNKNOWN";
            Path launcher = bundledLauncher(baseDir, appJdkDir, javaBin.getFileName());
            if (launcher != null) {
                Properties rel = readReleaseFile(launcher.getParent().getParent().resolve("release"));
                String vendor = rel.getProperty("IMPLEMENTOR", "").replace("\"", "").trim();
                if (!vendor.isBlank()) appJdkVendor = vendor;
                String probed = probe.apply(launcher);
                if (!probed.isBlank()) appJdkVersion = probed;
            } else if ("dev".equals(buildMode) && props.containsKey("appJdkDir")
                    && Path.of(appJdkRel).equals(Path.of(System.getProperty("java.home")))) {
                // Explicit current-VM development fixture only. Report the running VM
                // without launching an external JDK. Doctor still checks bundling.
                appJdkVersion = mgmtVersion;
                appJdkVendor = mgmtVendor;
            }
        }

        String qual;
        if (!appJdkPresent) {
            qual = "INCOMPLETE_DEV_PACKAGE";
        } else if ("release".equalsIgnoreCase(buildMode) && props.getProperty("qualificationStatus") != null) {
            qual = props.getProperty("qualificationStatus");
        } else {
            qual = "DEV-FIXTURE-NOT-FOR-RELEASE";
        }

        Info info = new Info(platformVersion, selectedMajor, appJdkPresent,
                appJdkVersion, appJdkVendor, appJdkLocation, mgmtVersion, mgmtVendor, buildMode, qual);
        if (!info.appJdkUsable()) {
            return new Info(platformVersion, selectedMajor, appJdkPresent, appJdkVersion,
                    appJdkVendor, appJdkLocation, mgmtVersion, mgmtVendor, buildMode, info.appJdkHealth());
        }
        return info;
    }

    // A whole-home alias may resolve inside the installation. Once resolved,
    // neither bin nor the launcher may redirect the probe to another path.
    private static Path bundledLauncher(Path base, Path appHome, Path name) {
        try {
            Path root = base.toRealPath();
            Path home = appHome.toRealPath();
            if (home.equals(root) || !home.startsWith(root)) return null;
            Path launcher = home.resolve("bin").resolve(name);
            if (launcher.toRealPath().equals(launcher)
                    && Files.isRegularFile(launcher, LinkOption.NOFOLLOW_LINKS)
                    && Files.size(launcher) > 0 && Files.isExecutable(launcher)) return launcher;
        } catch (IOException | SecurityException ignored) {
            // Report an unverified launcher rather than attempting a fallback.
        }
        return null;
    }

    static Path resolveInstallBase() {
        String override = System.getProperty("openveyra.home");
        if (override != null && !override.isBlank()) {
            return Path.of(override).toAbsolutePath().normalize();
        }
        String appPath = System.getProperty("jpackage.app-path");
        if (appPath != null && !appPath.isBlank()) {
            Path p = Path.of(appPath).toAbsolutePath().normalize().getParent();
            if (p != null) return p;
        }
        try {
            Path codeSrc = Path.of(RuntimeIdentity.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            Path parent = codeSrc.toAbsolutePath().normalize().getParent();
            if (parent != null) {
                if (Files.isRegularFile(parent.resolve("openveyra-runtime.properties"))) {
                    return parent;
                }
                if (parent.getParent() != null && Files.isRegularFile(parent.getParent().resolve("openveyra-runtime.properties"))) {
                    return parent.getParent();
                }
            }
        } catch (Exception ignored) {
        }
        return Path.of(".").toAbsolutePath().normalize();
    }

    private static Properties readReleaseFile(Path releaseFile) {
        Properties rel = new Properties();
        if (Files.isRegularFile(releaseFile, LinkOption.NOFOLLOW_LINKS)) {
            try (InputStream in = Files.newInputStream(releaseFile, LinkOption.NOFOLLOW_LINKS)) {
                rel.load(in);
            } catch (IOException ignored) {
            }
        }
        return rel;
    }

    static String probeJavaVersion(Path javaBin) {
        try {
            ProcessBuilder builder = new ProcessBuilder(javaBin.toString(), "-version").redirectErrorStream(true);
            // Identity probes must not inherit application-specific JVM options.
            builder.environment().remove("JAVA_TOOL_OPTIONS");
            builder.environment().remove("JDK_JAVA_OPTIONS");
            builder.environment().remove("_JAVA_OPTIONS");
            Process p = builder.start();
            if (!p.waitFor(5, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return "";
            }
            if (p.exitValue() != 0) return "";
            String out;
            try (InputStream input = p.getInputStream()) {
                out = new String(input.readNBytes(8192), StandardCharsets.UTF_8);
            }
            Matcher m = VERSION_PATTERN.matcher(out);
            return m.find() ? m.group(1) : "";
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return "";
        } catch (IOException | SecurityException ignored) {
            return "";
        }
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).startsWith("windows");
    }
}
