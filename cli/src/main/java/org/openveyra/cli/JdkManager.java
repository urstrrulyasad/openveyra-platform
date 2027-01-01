package org.openveyra.cli;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.StandardOpenOption;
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
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Locale;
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

    public record SelectionInfo(String source, String version, Path pin, String previousDefault,
                                List<JdkInstallation> candidates) {
        public String resolution() {
            return candidates.isEmpty() ? "MISSING" : candidates.size() == 1 ? "UNIQUE" : "AMBIGUOUS";
        }
    }

    public record JdkInstallation(String version, int major, Path home, boolean isDefault) {}

    // Selection is local operator preference, not signed-update anti-rollback state.
    // Keep current and rollback targets in a single atomically replaced snapshot.
    private static final Object SELECTION_LOCK = new Object();
    private static final String SELECTION_FILE = "jdk-selection-v2";
    private record Selection(String active, String previous) {}
    private final Path stateDir;

    public JdkManager(Path stateDir) {
        this.stateDir = stateDir;
    }

    public List<JdkInstallation> discover(List<Path> searchRoots) throws IOException {
        Map<Path, JdkInstallation> found = new LinkedHashMap<>();
        String currentDefault = readActiveDefault();
        if (currentDefault == null) currentDefault = DEFAULT_MAJOR;
        for (Path root : searchRoots) {
            if (root == null || !Files.isDirectory(root)) continue;
            // Both an explicitly selected application JDK and the actual installed
            // side-by-side layout (/opt/openveyra/jdk-N/app-jdk) are supported.
            addCandidate(found, root, currentDefault);
            if (isJdkHome(root) || isJdkHome(root.resolve("app-jdk"))) continue;
            try (Stream<Path> children = Files.list(root)) {
                var it = children.filter(Files::isDirectory).iterator();
                while (it.hasNext()) addCandidate(found, it.next(), currentDefault);
            } catch (java.nio.file.AccessDeniedException ignored) {
                // An inaccessible optional inventory root must not hide other installations.
            }
        }
        return found.values().stream()
                .sorted(Comparator.comparingInt(JdkInstallation::major)
                        .thenComparing(JdkInstallation::version).thenComparing(j -> j.home().toString()))
                .toList();
    }

    private static void addCandidate(Map<Path, JdkInstallation> found, Path candidate, String active) {
        if (candidate.getFileName() != null && candidate.getFileName().toString().equalsIgnoreCase("mgmt-runtime")) return;
        if (isJdkHome(candidate)) addIfValid(found, candidate, active);
        Path bundled = candidate.resolve("app-jdk");
        if (isJdkHome(bundled)) addIfValid(found, bundled, active);
        // Never recurse into mgmt-runtime or arbitrary project directories.
    }

    /** Resolve the effective preference to exactly one locally discovered application JDK. */
    public JdkInstallation resolveInstallation(Path project, List<Path> roots) throws IOException {
        return unique(matching(resolveEffectiveVersion(project), roots));
    }

    private List<JdkInstallation> matching(String desired, List<Path> roots) throws IOException {
        return discover(roots).stream().filter(j -> desired.matches("[0-9]+")
                ? desired.equals(Integer.toString(j.major())) : desired.equals(j.version())).toList();
    }

    private static JdkInstallation unique(List<JdkInstallation> matches) {
        if (matches.size() != 1) throw new IllegalStateException(matches.isEmpty()
                ? "No installed application JDK matches the selected version"
                : "Multiple installed JDKs match; pin an exact version or select a trusted --root");
        return matches.get(0);
    }

    /** Explicit child invocation only; never modifies the parent process environment or OS PATH. */
    public int runJava(Path project, List<Path> roots, List<String> arguments) throws IOException, InterruptedException {
        JdkInstallation selected = resolveInstallation(project, roots);
        Path executable = selected.home().resolve("bin").resolve(javaExecutable());
        String actual = RuntimeIdentity.probeJavaVersion(executable);
        String preference = resolveEffectiveVersion(project);
        if (actual.isBlank() || parseMajor(actual) != selected.major()
                || !(preference.matches("[0-9]+") ? preference.equals(Integer.toString(parseMajor(actual)))
                : preference.equals(actual)))
            throw new IllegalStateException("Selected application JDK did not pass the live version probe");
        List<String> command = new ArrayList<>();
        command.add(executable.toString());
        command.addAll(arguments);
        ProcessBuilder process = new ProcessBuilder(command).directory(project.toAbsolutePath().normalize().toFile())
                .inheritIO();
        process.environment().put("JAVA_HOME", selected.home().toString());
        String path = process.environment().getOrDefault("PATH", "");
        process.environment().put("PATH", selected.home().resolve("bin") + (path.isEmpty() ? "" : java.io.File.pathSeparator + path));
        Process child = process.start();
        try {
            return child.waitFor();
        } catch (InterruptedException e) {
            child.destroyForcibly();
            Thread.currentThread().interrupt();
            throw e;
        }
    }

    public void pinProject(Path projectDir, String version) throws IOException {
        validateVersionToken(version);
        Files.createDirectories(projectDir);
        atomicWrite(projectDir.resolve(PROJECT_PIN_FILE), version.trim() + "\n");
    }

    private static Path nearestPin(Path projectDir) {
        for (Path cursor = projectDir.toAbsolutePath().normalize(); cursor != null; cursor = cursor.getParent()) {
            Path pin = cursor.resolve(PROJECT_PIN_FILE);
            if (Files.exists(pin, LinkOption.NOFOLLOW_LINKS)) return pin;
        }
        return null;
    }

    public String resolveEffectiveVersion(Path projectDir) throws IOException {
        Path pin = nearestPin(projectDir);
        if (pin != null) return readPreference(pin);
        String active = readActiveDefault();
        return active == null ? DEFAULT_MAJOR : active;
    }

    /** Read-only metadata, never execute a JVM when explaining a selection. */
    public SelectionInfo explain(Path projectDir, List<Path> roots) throws IOException {
        Path pin = nearestPin(projectDir);
        Selection saved = readSelection();
        String source = pin != null ? "PROJECT_PIN" : saved.active() == null ? "BUILT_IN" : "USER_DEFAULT";
        String version = pin != null ? readPreference(pin) : saved.active() == null ? DEFAULT_MAJOR : saved.active();
        return new SelectionInfo(source, version, pin, saved.previous(), matching(version, roots));
    }

    /** Select exactly one discovered application version, without ever persisting a path. */
    public String selectInstalled(String version, List<Path> roots) throws IOException {
        validateVersionToken(version);
        return withSelectionLock(() -> {
            String resolved = unique(matching(version.trim(), roots)).version();
            Selection current = readSelection();
            String active = current.active() == null ? DEFAULT_MAJOR : current.active();
            if (!resolved.equals(active)) writeSelection(new Selection(resolved, active));
            return resolved;
        });
    }

    /** Do not consume the previous preference when it is unavailable or ambiguous. */
    public String rollbackInstalled(List<Path> roots) throws IOException {
        return withSelectionLock(() -> {
            Selection current = readSelection();
            if (current.previous() == null || current.previous().equals(current.active()))
                throw new IllegalStateException("No previous JDK selection recorded for rollback");
            // Validate the old preference but restore its original scope (major vs exact).
            unique(matching(current.previous(), roots));
            writeSelection(new Selection(current.previous(), null));
            return current.previous();
        });
    }

    public void setActiveDefault(String version) throws IOException {
        validateVersionToken(version);
        String target = version.trim();
        withSelectionLock(() -> {
            Selection current = readSelection();
            String active = current.active() == null ? DEFAULT_MAJOR : current.active();
            // Idempotent selection never destroys the previous rollback target.
            if (!target.equals(active)) writeSelection(new Selection(target, active));
            else if (current.active() == null) writeSelection(new Selection(target, current.previous()));
            return target;
        });
    }

    public String rollbackDefault() throws IOException {
        return withSelectionLock(() -> {
            Selection current = readSelection();
            if (current.previous() == null || current.previous().equals(current.active()))
                throw new IllegalStateException("No previous JDK selection recorded for rollback");
            // Consume this one-step rollback. A second rollback must not silently
            // reactivate the version the operator just rolled back from.
            writeSelection(new Selection(current.previous(), null));
            return current.previous();
        });
    }

    public String readActiveDefault() throws IOException {
        return readSelection().active();
    }

    private Selection readSelection() throws IOException {
        Path state = stateDir.resolve(SELECTION_FILE);
        if (!Files.exists(state, LinkOption.NOFOLLOW_LINKS)) {
            // Read legacy preferences for compatibility; first successful mutation
            // atomically migrates them without deleting or rewriting legacy files.
            Path active = stateDir.resolve("active-jdk"), previous = stateDir.resolve("previous-jdk");
            String a = Files.exists(active, LinkOption.NOFOLLOW_LINKS) ? readPreference(active) : null;
            String p = Files.exists(previous, LinkOption.NOFOLLOW_LINKS) ? readPreference(previous) : null;
            return new Selection(a, p);
        }
        if (!Files.isRegularFile(state, LinkOption.NOFOLLOW_LINKS) || Files.size(state) > 256)
            throw new IOException("Invalid JDK selection state");
        byte[] bytes;
        try (InputStream input = Files.newInputStream(state, LinkOption.NOFOLLOW_LINKS)) {
            bytes = input.readNBytes(257);
        }
        if (bytes.length > 256) throw new IOException("JDK selection state too large");
        String[] lines = new String(bytes, StandardCharsets.US_ASCII).split("\n", -1);
        if (lines.length != 4 || !"schema=2".equals(lines[0]) || !lines[1].startsWith("active=")
                || !lines[2].startsWith("previous=") || !lines[3].isEmpty())
            throw new IOException("Malformed JDK selection state");
        String active = lines[1].substring(7), previous = lines[2].substring(9);
        try {
            validateVersionToken(active);
            if (!active.equals(active.trim())) throw new IllegalArgumentException("Whitespace");
            if (!previous.equals("-")) {
                validateVersionToken(previous);
                if (!previous.equals(previous.trim())) throw new IllegalArgumentException("Whitespace");
            }
        } catch (IllegalArgumentException e) {
            throw new IOException("Malformed JDK selection state", e);
        }
        return new Selection(active, "-".equals(previous) ? null : previous);
    }

    private void writeSelection(Selection selection) throws IOException {
        atomicWrite(stateDir.resolve(SELECTION_FILE), "schema=2\nactive=" + selection.active()
                + "\nprevious=" + (selection.previous() == null ? "-" : selection.previous()) + "\n");
    }

    @FunctionalInterface
    private interface SelectionOperation { String run() throws IOException; }

    private String withSelectionLock(SelectionOperation operation) throws IOException {
        synchronized (SELECTION_LOCK) {
            Files.createDirectories(stateDir);
            Path lock = stateDir.resolve(".jdk-selection.lock");
            if (Files.exists(lock, LinkOption.NOFOLLOW_LINKS) && !Files.isRegularFile(lock, LinkOption.NOFOLLOW_LINKS))
                throw new IOException("Unsafe JDK selection lock");
            try (FileChannel channel = FileChannel.open(lock, StandardOpenOption.CREATE, StandardOpenOption.WRITE,
                         LinkOption.NOFOLLOW_LINKS);
                 FileLock ignored = channel.lock()) {
                return operation.run();
            }
        }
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

    private static String javaExecutable() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win") ? "java.exe" : "java";
    }

    public static boolean isJdkHome(Path dir) {
        return Files.isRegularFile(dir.resolve("release"))
                && Files.isRegularFile(dir.resolve("bin").resolve(javaExecutable()));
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

    private static void addIfValid(Map<Path, JdkInstallation> found, Path jdkHome, String currentDefault) {
        try {
            jdkHome = jdkHome.toRealPath();
            if (jdkHome.getFileName() != null && jdkHome.getFileName().toString().equalsIgnoreCase("mgmt-runtime")) return;
            Path release = jdkHome.resolve("release");
            if (Files.size(release) > 65536) return;
            String releaseText = Files.readString(release, StandardCharsets.UTF_8);
            Matcher m = VERSION_LINE.matcher(releaseText);
            if (m.find()) {
                String ver = m.group(1);
                validateVersionToken(ver);
                int major = parseMajor(ver);
                if (major <= 0) return;
                boolean def = ver.equals(currentDefault) || String.valueOf(major).equals(currentDefault);
                found.putIfAbsent(jdkHome, new JdkInstallation(ver, major, jdkHome, def));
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

    private static String readPreference(Path file) throws IOException {
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || Files.size(file) > 128)
            throw new IOException("Invalid JDK preference file");
        try (InputStream input = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            byte[] raw = input.readNBytes(129);
            if (raw.length > 128) throw new IOException("JDK preference too large");
            String value = new String(raw, StandardCharsets.UTF_8).trim();
            validateVersionToken(value);
            return value;
        }
    }

    private static void atomicWrite(Path target, String content) throws IOException {
        Path parent = target.toAbsolutePath().getParent();
        Files.createDirectories(parent);
        Path tmp = Files.createTempFile(parent, ".openveyra-jdk-", ".tmp");
        try {
            try (FileChannel channel = FileChannel.open(tmp, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                ByteBuffer buffer = ByteBuffer.wrap(content.getBytes(StandardCharsets.UTF_8));
                while (buffer.hasRemaining()) channel.write(buffer);
                channel.force(true);
            }
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally { Files.deleteIfExists(tmp); }
    }

    public static List<Path> defaultSearchRoots() {
        List<Path> roots = new ArrayList<>();
        String env = System.getenv("OPENVEYRA_JDK_HOME");
        if (env != null && !env.isBlank()) {
            roots.add(Path.of(env));
        }
        String installed = System.getProperty("openveyra.home");
        if (installed != null && !installed.isBlank()) roots.add(Path.of(installed));
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) {
            Path programs = Path.of(System.getenv().getOrDefault("ProgramFiles", "C:\\Program Files"));
            roots.add(programs.resolve("OpenVeyra"));
            roots.add(programs.resolve("OpenVeyra").resolve("jdks"));
            roots.add(Path.of("C:\\Program Files\\Java"));
            roots.add(Path.of("C:\\Program Files\\Eclipse Adoptium"));
        } else {
            roots.add(Path.of("/opt/openveyra"));
            roots.add(Path.of("/opt/openveyra/jdks"));
            roots.add(Path.of("/usr/lib/jvm"));
        }
        return roots;
    }
}
