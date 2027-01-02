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
import java.nio.file.attribute.BasicFileAttributes;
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
        return discover(searchRoots,false);
    }

    private List<JdkInstallation> discover(List<Path> searchRoots, boolean strictMetadata) throws IOException {
        Map<Path, JdkInstallation> found = new LinkedHashMap<>();
        String currentDefault = readActiveDefault();
        if (currentDefault == null) currentDefault = DEFAULT_MAJOR;
        for (Path root : searchRoots) {
            if (root == null || !isDirectory(root,strictMetadata)) continue;
            // Both an explicitly selected application JDK and the actual installed
            // side-by-side layout (/opt/openveyra/jdk-N/app-jdk) are supported.
            addCandidate(found, root, currentDefault,strictMetadata);
            if (isJdkHome(root,strictMetadata) || isJdkHome(root.resolve("app-jdk"),strictMetadata)) continue;
            try (Stream<Path> children = Files.list(root)) {
                var it = children.iterator();
                while (it.hasNext()) {
                    Path child = it.next();
                    if (isDirectory(child,strictMetadata))
                        addCandidate(found, child, currentDefault,strictMetadata);
                }
            } catch (java.nio.file.AccessDeniedException denied) {
                // Inventory is best-effort, but checked selection may not
                // infer uniqueness when a recognized root cannot be enumerated.
                if (strictMetadata) throw denied;
            }
        }
        return found.values().stream()
                .sorted(Comparator.comparingInt(JdkInstallation::major)
                        .thenComparing(JdkInstallation::version).thenComparing(j -> j.home().toString()))
                .toList();
    }

    private static void addCandidate(Map<Path, JdkInstallation> found, Path candidate, String active, boolean strictMetadata) throws IOException {
        if (candidate.getFileName() != null && candidate.getFileName().toString().equalsIgnoreCase("mgmt-runtime")) return;
        if (isJdkHome(candidate,strictMetadata)) addIfValid(found, candidate, active,strictMetadata);
        Path bundled = candidate.resolve("app-jdk");
        if (isJdkHome(bundled,strictMetadata)) addIfValid(found, bundled, active,strictMetadata);
        // Never recurse into mgmt-runtime or arbitrary project directories.
    }

    /** Resolve the effective preference to exactly one locally discovered application JDK. */
    public JdkInstallation resolveInstallation(Path project, List<Path> roots) throws IOException {
        // A best-effort inventory may omit a damaged installation. Explicit
        // resolution must use the same strict discovery boundary as checked
        // preference changes, before returning a launcher or starting a JVM.
        return checkedSelection(unique(matching(resolveEffectiveVersion(project), roots, true)));
    }

    private List<JdkInstallation> matching(String desired, List<Path> roots, boolean strictMetadata) throws IOException {
        return discover(roots,strictMetadata).stream().filter(j -> desired.matches("[0-9]+")
                ? desired.equals(Integer.toString(j.major())) : desired.equals(j.version())).toList();
    }

    private static JdkInstallation unique(List<JdkInstallation> matches) {
        if (matches.size() != 1) throw new IllegalStateException(matches.isEmpty()
                ? "No installed application JDK matches the selected version"
                : "Multiple installed JDKs match; pin an exact version or select a trusted --root");
        return matches.get(0);
    }

    /** A directory inventory is not proof that its launcher belongs to that
     * application JDK. In particular a bin or java link can point at a private
     * management runtime, even with otherwise well-formed release metadata.
     * Checked selection and explicit launch/home resolution must share this boundary.
     */
    private static JdkInstallation checkedSelection(JdkInstallation selected) throws IOException {
        verifiedRelease(selected);
        launcherAttributes(physicalLauncher(selected));
        return selected;
    }

    private static Path physicalLauncher(JdkInstallation selected) throws IOException {
        Path bin = selected.home().resolve("bin"), launcher = bin.resolve(javaExecutable());
        if (!Files.isDirectory(bin, LinkOption.NOFOLLOW_LINKS) || !bin.equals(bin.toRealPath())
                || !Files.isRegularFile(launcher, LinkOption.NOFOLLOW_LINKS) || !launcher.equals(launcher.toRealPath()))
            throw new SecurityException("Unsafe selected launcher");
        return launcher;
    }

    /** Redacted result of hashing the fixed selected application launcher only. */
    public record SelectionIntegrity(String source, String requestedVersion, String resolution,
                                     int matches, String selectedVersion, Integer major, String result) {}

    private static final long MAX_LAUNCHER_BYTES = 64L * 1024 * 1024;
    private static final long MAX_HASH_NANOS = java.util.concurrent.TimeUnit.SECONDS.toNanos(10);

    /**
     * Verify the actual selected launcher bytes against a separately obtained
     * digest. Metadata alone is not publisher provenance; never execute any JDK
     * or return the executable path or digest from this method.
     */
    public SelectionIntegrity verifySelection(Path project, List<Path> roots, String expectedSha256) throws IOException {
        if (expectedSha256 == null || !expectedSha256.matches("(?i)[0-9a-f]{64}")
                || !Files.isDirectory(project,LinkOption.NOFOLLOW_LINKS)
                || !project.toRealPath().equals(project.toRealPath(LinkOption.NOFOLLOW_LINKS)))
            throw new SecurityException("Invalid selection verification inputs");
        SelectionInfo before = explain(project,roots,true);
        if (!strictVersion(before.version())) throw new SecurityException("Invalid selected preference");
        int count = before.candidates().size();
        if (count > 256) throw new SecurityException("Too many candidate installations");
        if (count != 1) {
            // A report of absence/ambiguity must never hash a substitute.
            if (!before.equals(explain(project,roots,true))) throw new SecurityException("Selection changed");
            return new SelectionIntegrity(before.source(),before.version(),before.resolution(),count,
                    null,null,before.resolution());
        }
        JdkInstallation chosen = before.candidates().get(0);
        if (!strictVersion(chosen.version())) throw new SecurityException("Invalid release version");
        String release = verifiedRelease(chosen);
        Path launcher = physicalLauncher(chosen);
        var original = launcherAttributes(launcher);
        MessageDigest md;
        try { md=MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException impossible) { throw new AssertionError(impossible); }
        long total = 0, started = System.nanoTime();
        try (InputStream in = Files.newInputStream(launcher,LinkOption.NOFOLLOW_LINKS)) {
            byte[] buffer = new byte[32768];
            int n;
            while ((n=in.read(buffer)) != -1) {
                total += n;
                if (total > MAX_LAUNCHER_BYTES || total > original.size()
                        || System.nanoTime()-started > MAX_HASH_NANOS || Thread.currentThread().isInterrupted())
                    throw new SecurityException("Selected launcher changed or hash budget exceeded");
                md.update(buffer,0,n);
            }
        }
        if (System.nanoTime()-started > MAX_HASH_NANOS || Thread.currentThread().isInterrupted())
            throw new SecurityException("Hash budget exceeded");
        var after = launcherAttributes(launcher);
        // Refuse a changed path, file or preference instead of claiming that
        // an earlier selection represents the current project.
        if (total != original.size() || original.size() != after.size()
                || !original.lastModifiedTime().equals(after.lastModifiedTime())
                || !java.util.Objects.equals(original.fileKey(),after.fileKey())
                || !launcher.equals(launcher.toRealPath())
                || !release.equals(verifiedRelease(chosen))
                || !before.equals(explain(project,roots,true)))
            throw new SecurityException("Selected installation or preference changed");
        boolean matched = MessageDigest.isEqual(md.digest(),HexFormat.of().parseHex(expectedSha256));
        return new SelectionIntegrity(before.source(),before.version(),"UNIQUE",1,
                chosen.version(),chosen.major(),matched ? "MATCH" : "MISMATCH");
    }

    private static boolean strictVersion(String version) {
        return version != null && version.matches("[0-9][0-9A-Za-z._+-]{0,31}");
    }

    /** Re-read bounded, physical release metadata; do not trust discovery's first regex hit. */
    private static String verifiedRelease(JdkInstallation chosen) throws IOException {
        String text = readVerifiedRelease(chosen.home().resolve("release"));
        if (!chosen.version().equals(strictReleaseVersion(text)))
            throw new SecurityException("Release version changed");
        return text;
    }

    private static String readVerifiedRelease(Path file) throws IOException {
        if (!Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS) || !file.equals(file.toRealPath()))
            throw new SecurityException("Unsafe release metadata");
        var before = launcherAttributes(file);
        if (before.size() > 65536) throw new SecurityException("Oversized release metadata");
        byte[] raw;
        try (InputStream in = Files.newInputStream(file,LinkOption.NOFOLLOW_LINKS)) {
            raw = in.readNBytes(65537);
        }
        var after = launcherAttributes(file);
        if (raw.length != before.size() || before.size()!=after.size()
                || !before.lastModifiedTime().equals(after.lastModifiedTime())
                || !java.util.Objects.equals(before.fileKey(),after.fileKey())
                || !file.equals(file.toRealPath()))
            throw new SecurityException("Release metadata changed");
        return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(raw)).toString();
    }

    private static String strictReleaseVersion(String text) {
        Matcher version = VERSION_LINE.matcher(text);
        if (!version.find()) throw new SecurityException("Missing release version");
        String token=version.group(1);
        if (!strictVersion(token) || version.find()) throw new SecurityException("Ambiguous or malformed release version");
        long exact = text.lines().filter(line -> line.equals("JAVA_VERSION=\"" + token + "\"")).count();
        long declarations = text.lines().filter(line -> line.stripLeading().startsWith("JAVA_VERSION=")).count();
        if (exact != 1 || declarations != 1) throw new SecurityException("Invalid release declaration");
        return token;
    }

    private static BasicFileAttributes launcherAttributes(Path launcher) throws IOException {
        var attrs = Files.readAttributes(launcher,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        if (!attrs.isRegularFile() || attrs.size() < 1 || attrs.size() > MAX_LAUNCHER_BYTES)
            throw new SecurityException("Invalid selected launcher");
        if (launcher.getFileSystem().supportedFileAttributeViews().contains("unix")
                && ((Number)Files.getAttribute(launcher,"unix:nlink",LinkOption.NOFOLLOW_LINKS)).longValue()!=1)
            throw new SecurityException("Linked launcher refused");
        return attrs;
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
        if (!selected.equals(resolveInstallation(project, roots)))
            throw new IllegalStateException("JDK selection changed during version probe");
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

    /** Pin one installed release locally, never the trusted search path or a user default. */
    public String pinInstalled(Path project, String version, List<Path> roots) throws IOException {
        validateVersionToken(version);
        Path directory = project.toAbsolutePath().normalize();
        if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)
                || !project.toRealPath().equals(directory.toRealPath(LinkOption.NOFOLLOW_LINKS)))
            throw new IOException("An existing physical project directory is required");
        String resolved = checkedSelection(unique(matching(version.trim(), roots, true))).version();
        Path pin = directory.resolve(PROJECT_PIN_FILE);
        try {
            atomicWrite(pin, resolved + "\n", true);
        } catch (java.nio.file.FileAlreadyExistsException exists) {
            throw new IOException("A project pin already exists; inspect it with jdk explain before changing it");
        }
        return resolved;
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
        return explain(projectDir,roots,false);
    }

    private SelectionInfo explain(Path projectDir, List<Path> roots, boolean strictMetadata) throws IOException {
        Path pin = nearestPin(projectDir);
        Selection saved = readSelection();
        String source = pin != null ? "PROJECT_PIN" : saved.active() == null ? "BUILT_IN" : "USER_DEFAULT";
        String version = pin != null ? readPreference(pin) : saved.active() == null ? DEFAULT_MAJOR : saved.active();
        return new SelectionInfo(source, version, pin, saved.previous(), matching(version,roots,strictMetadata));
    }

    /** Select exactly one discovered application version, without ever persisting a path. */
    public String selectInstalled(String version, List<Path> roots) throws IOException {
        validateVersionToken(version);
        return withSelectionLock(() -> {
            String resolved = checkedSelection(unique(matching(version.trim(), roots, true))).version();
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
            checkedSelection(unique(matching(current.previous(), roots, true)));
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

    private static BasicFileAttributes strictAttributes(Path path) throws IOException {
        try {
            // Canonical aliases of an entire JDK are supported; validate the
            // selected release and launcher physically at the later boundary.
            return Files.readAttributes(path,BasicFileAttributes.class);
        } catch (java.nio.file.NoSuchFileException missing) {
            if (Files.notExists(path,LinkOption.NOFOLLOW_LINKS)) return null;
            // A dangling final link or ambiguous absence is not a known
            // absent installation. Do not quietly shrink the candidate set.
            throw missing;
        }
    }

    private static boolean isDirectory(Path path, boolean strictMetadata) throws IOException {
        if (!strictMetadata) return Files.isDirectory(path);
        var attributes = strictAttributes(path);
        return attributes != null && attributes.isDirectory();
    }

    private static boolean isJdkHome(Path dir, boolean strictMetadata) throws IOException {
        if (!strictMetadata) return isJdkHome(dir);
        var release = strictAttributes(dir.resolve("release"));
        if (release == null || !release.isRegularFile()) return false;
        var launcher = strictAttributes(dir.resolve("bin").resolve(javaExecutable()));
        return launcher != null && launcher.isRegularFile();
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

    private static void addIfValid(Map<Path, JdkInstallation> found, Path jdkHome, String currentDefault, boolean strictMetadata) {
        try {
            jdkHome = jdkHome.toRealPath();
            if (jdkHome.getFileName() != null && jdkHome.getFileName().toString().equalsIgnoreCase("mgmt-runtime")) return;
            Path release = jdkHome.resolve("release");
            if (strictMetadata) {
                String version = strictReleaseVersion(readVerifiedRelease(release));
                int major = parseMajor(version);
                if (major <= 0) throw new SecurityException("Invalid release major");
                boolean def = version.equals(currentDefault) || String.valueOf(major).equals(currentDefault);
                found.putIfAbsent(jdkHome,new JdkInstallation(version,major,jdkHome,def));
                return;
            }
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
            // Preserve ordinary inventory behavior. The new integrity operation
            // instead refuses malformed or unsafe candidate metadata before use.
            if (strictMetadata) throw new SecurityException("JDK release metadata refused",ignored);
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
        atomicWrite(target, content, false);
    }

    private static void atomicWrite(Path target, String content, boolean createOnly) throws IOException {
        Path parent = target.toAbsolutePath().getParent();
        if (!createOnly) Files.createDirectories(parent);
        Path tmp = Files.createTempFile(parent, ".openveyra-jdk-", ".tmp");
        try {
            try (FileChannel channel = FileChannel.open(tmp, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                ByteBuffer buffer = ByteBuffer.wrap(content.getBytes(StandardCharsets.UTF_8));
                while (buffer.hasRemaining()) channel.write(buffer);
                channel.force(true);
            }
            // ATOMIC_MOVE may overwrite a concurrent writer even without REPLACE_EXISTING.
            // Publish the complete file with create-only semantics, or fail closed.
            if (createOnly) Files.createLink(target, tmp);
            else Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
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
