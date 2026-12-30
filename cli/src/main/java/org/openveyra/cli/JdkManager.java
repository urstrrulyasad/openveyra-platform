package org.openveyra.cli;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Properties;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Multi-JDK manager supporting discovery, SHA-256 verification, global default selection,
 * per-project .openveyra-java-version pinning, and atomic rollback without external tools.
 */
public final class JdkManager {
    public static final String PROJECT_PIN_FILE = ".openveyra-java-version";
    public static final String DEFAULT_MAJOR = "21";
    private static final Pattern VERSION_LINE = Pattern.compile("JAVA_VERSION=\"([^\"]+)\"");

    public record JdkInstallation(String version, int major, Path home, boolean isDefault) {}

    private final Path stateDir;

    public JdkManager(Path stateDir) {
        this.stateDir = stateDir;
    }

    public List<JdkInstallation> discover(List<Path> searchRoots) throws IOException {
        List<JdkInstallation> found = new ArrayList<>();
        String currentDefault = readActiveDefault();
        for (Path root : searchRoots) {
            if (root == null || !Files.isDirectory(root)) {
                continue;
            }
            if (isJdkHome(root)) {
                addIfValid(found, root, currentDefault);
                continue;
            }
            try (Stream<Path> children = Files.list(root)) {
                children.filter(Files::isDirectory)
                        .filter(JdkManager::isJdkHome)
                        .forEach(p -> addIfValid(found, p, currentDefault));
            }
        }
        found.sort(Comparator.comparingInt(JdkInstallation::major).thenComparing(JdkInstallation::version));
        return found;
    }

    public void pinProject(Path projectDir, String version) throws IOException {
        validateVersionToken(version);
        Files.createDirectories(projectDir);
        atomicWrite(projectDir.resolve(PROJECT_PIN_FILE), version.trim() + "\n");
    }

    public String resolveEffectiveVersion(Path projectDir) throws IOException {
        Path cursor = projectDir.toAbsolutePath().normalize();
        while (cursor != null) {
            Path pin = cursor.resolve(PROJECT_PIN_FILE);
            if (Files.isRegularFile(pin)) {
                return Files.readString(pin, StandardCharsets.UTF_8).trim();
            }
            cursor = cursor.getParent();
        }
        String active = readActiveDefault();
        return active == null ? DEFAULT_MAJOR : active;
    }

    public void setActiveDefault(String version) throws IOException {
        validateVersionToken(version);
        Files.createDirectories(stateDir);
        Path active = stateDir.resolve("active-jdk");
        Path previous = stateDir.resolve("previous-jdk");
        if (Files.isRegularFile(active)) {
            atomicWrite(previous, Files.readString(active, StandardCharsets.UTF_8));
        }
        atomicWrite(active, version.trim() + "\n");
    }

    public String rollbackDefault() throws IOException {
        Path previous = stateDir.resolve("previous-jdk");
        if (!Files.isRegularFile(previous)) {
            throw new IllegalStateException("No previous JDK selection recorded for rollback");
        }
        String prev = Files.readString(previous, StandardCharsets.UTF_8).trim();
        validateVersionToken(prev);
        atomicWrite(stateDir.resolve("active-jdk"), prev + "\n");
        return prev;
    }

    public String readActiveDefault() throws IOException {
        Path active = stateDir.resolve("active-jdk");
        if (!Files.isRegularFile(active)) {
            return null;
        }
        return Files.readString(active, StandardCharsets.UTF_8).trim();
    }

    public static boolean verifySha256(Path file, String expectedHex) throws IOException {
        if (expectedHex == null || !expectedHex.matches("(?i)[0-9a-f]{64}") || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
            return false;
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
                byte[] buf = new byte[16384];
                int n;
                while ((n = in.read(buf)) != -1) {
                    md.update(buf, 0, n);
                }
            }
            String actual = HexFormat.of().formatHex(md.digest());
            return MessageDigest.isEqual(
                    actual.getBytes(StandardCharsets.UTF_8),
                    expectedHex.toLowerCase().getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static boolean isJdkHome(Path dir) {
        return Files.isRegularFile(dir.resolve("release"))
                && (Files.isRegularFile(dir.resolve("bin/java")) || Files.isRegularFile(dir.resolve("bin/java.exe")));
    }

    public static int parseMajor(String version) {
        if (version == null || version.isBlank()) {
            return -1;
        }
        String[] parts = version.split("[._+-]");
        if (parts[0].equals("1") && parts.length > 1) {
            return Integer.parseInt(parts[1]);
        }
        return Integer.parseInt(parts[0]);
    }

    private static void addIfValid(List<JdkInstallation> found, Path jdkHome, String currentDefault) {
        try {
            String releaseText = Files.readString(jdkHome.resolve("release"), StandardCharsets.UTF_8);
            Matcher m = VERSION_LINE.matcher(releaseText);
            if (m.find()) {
                String ver = m.group(1);
                int major = parseMajor(ver);
                boolean def = ver.equals(currentDefault) || String.valueOf(major).equals(currentDefault);
                found.add(new JdkInstallation(ver, major, jdkHome.toAbsolutePath().normalize(), def));
            }
        } catch (Exception ignored) {
            // Skip unreadable JDK release files safely.
        }
    }

    private static void validateVersionToken(String version) {
        if (version == null || !version.trim().matches("[0-9][0-9A-Za-z._+-]{0,31}")) {
            throw new IllegalArgumentException("Invalid JDK version token");
        }
    }

    private static void atomicWrite(Path target, String content) throws IOException {
        Files.createDirectories(target.toAbsolutePath().getParent());
        Path tmp = target.resolveSibling("." + target.getFileName() + ".tmp");
        Files.writeString(tmp, content, StandardCharsets.UTF_8);
        try {
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    public static List<Path> defaultSearchRoots() {
        List<Path> roots = new ArrayList<>();
        String env = System.getenv("OPENVEYRA_JDK_HOME");
        if (env != null && !env.isBlank()) {
            roots.add(Path.of(env));
        }
        String os = System.getProperty("os.name", "").toLowerCase();
        if (os.contains("win")) {
            roots.add(Path.of("C:\\Program Files\\OpenVeyra\\jdks"));
            roots.add(Path.of("C:\\Program Files\\Java"));
            roots.add(Path.of("C:\\Program Files\\Eclipse Adoptium"));
        } else {
            roots.add(Path.of("/opt/openveyra/jdks"));
            roots.add(Path.of("/usr/lib/jvm"));
        }
        return roots;
    }
}
