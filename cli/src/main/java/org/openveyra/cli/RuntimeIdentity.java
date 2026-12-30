package org.openveyra.cli;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;
import java.util.concurrent.TimeUnit;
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
        public String toJson() {
            return String.format(
                    "{\"product\":\"OpenVeyra\",\"platformVersion\":\"%s\",\"selectedJdkMajor\":\"%s\","
                            + "\"appJdkPresent\":%s,\"appJdkVersion\":\"%s\",\"appJdkVendor\":\"%s\","
                            + "\"appJdkLocation\":\"%s\",\"mgmtRuntimeVersion\":\"%s\",\"mgmtRuntimeVendor\":\"%s\","
                            + "\"buildMode\":\"%s\",\"qualificationStatus\":\"%s\"}",
                    esc(platformVersion), esc(selectedJdkMajor), appJdkPresent,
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
        Path baseDir = resolveInstallBase();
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

        if (appJdkPresent) {
            Properties rel = readReleaseFile(appJdkDir.resolve("release"));
            appJdkVendor = rel.getProperty("IMPLEMENTOR", "").replace("\"", "").trim();
            String probed = probeJavaVersion(javaBin);
            if (!probed.isBlank()) {
                appJdkVersion = probed;
            } else {
                appJdkVersion = rel.getProperty("JAVA_VERSION", "UNKNOWN").replace("\"", "").trim();
            }
            if (appJdkVendor.isBlank()) {
                appJdkVendor = "UNKNOWN";
            }
        }

        String mgmtVersion = System.getProperty("java.version", "UNKNOWN");
        String mgmtVendor = System.getProperty("java.vendor", "UNKNOWN");
        String qual;
        if (!appJdkPresent) {
            qual = "INCOMPLETE_DEV_PACKAGE";
        } else if ("release".equalsIgnoreCase(buildMode) && props.getProperty("qualificationStatus") != null) {
            qual = props.getProperty("qualificationStatus");
        } else {
            qual = props.getProperty("qualificationStatus", "DEV-FIXTURE-NOT-FOR-RELEASE");
        }

        return new Info(
                platformVersion, selectedMajor, appJdkPresent,
                appJdkVersion, appJdkVendor, appJdkLocation,
                mgmtVersion, mgmtVendor, buildMode, qual
        );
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
        if (Files.isRegularFile(releaseFile)) {
            try (InputStream in = Files.newInputStream(releaseFile)) {
                rel.load(in);
            } catch (IOException ignored) {
            }
        }
        return rel;
    }

    private static String probeJavaVersion(Path javaBin) {
        try {
            Process p = new ProcessBuilder(javaBin.toString(), "-version")
                    .redirectErrorStream(true)
                    .start();
            if (!p.waitFor(5, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return "";
            }
            String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            Matcher m = VERSION_PATTERN.matcher(out);
            return m.find() ? m.group(1) : "";
        } catch (Exception ignored) {
            return "";
        }
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase().contains("win");
    }
}
