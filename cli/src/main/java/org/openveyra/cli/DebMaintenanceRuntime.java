package org.openveyra.cli;

import org.openveyra.security.PersistentAntiRollbackStore;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.List;
import java.util.regex.Pattern;

/** Ensure dpkg cannot replace the JVM and management code conducting its own transaction. */
final class DebMaintenanceRuntime {
    private static final int MAX_MISSING_ANCESTORS = 128;

    private DebMaintenanceRuntime() {}

    static void requireExternal(String major, List<Path> inputs) throws Exception {
        if (!major.matches("8|11|17|21|25")) throw new SecurityException("Invalid target JDK");
        Path target = Path.of("/opt/openveyra/jdk-" + major);
        List<Path> runtime = List.of(
                Path.of(ProcessHandle.current().info().command()
                        .orElseThrow(() -> new IOException("Cannot determine maintenance JVM"))),
                Path.of(System.getProperty("java.home")),
                Path.of(DebUpdateCommand.class.getProtectionDomain().getCodeSource().getLocation().toURI()),
                Path.of(PersistentAntiRollbackStore.class.getProtectionDomain().getCodeSource().getLocation().toURI()),
                Path.of("").toAbsolutePath());
        requireOutside(target, runtime, System.getProperty("java.class.path"), inputs);
    }

    static void requireOutside(Path target, List<Path> runtime, String classPath, List<Path> inputs) throws IOException {
        // The installation can be absent after an interrupted transaction, but
        // an existing or redirected ancestor is not a safe replacement boundary.
        if (!target.isAbsolute() || !target.equals(target.normalize()))
            throw new IOException("Invalid maintenance target");
        for (Path existing = target; existing != null; existing = existing.getParent()) {
            if (Files.notExists(existing, LinkOption.NOFOLLOW_LINKS)) continue;
            if (!Files.isDirectory(existing, LinkOption.NOFOLLOW_LINKS)
                    || !existing.equals(existing.toRealPath()))
                throw new IOException("Unsafe maintenance target");
            break;
        }

        for (Path path : runtime) requireOutside(target, path, false);
        if (classPath == null) throw new IOException("Cannot determine maintenance classpath");
        for (String entry : classPath.split(Pattern.quote(File.pathSeparator), -1))
            requireOutside(target, Path.of(entry), true);
        // Protect the retained package directories and state/key from dpkg
        // replacement as well. The ordinary administrator path and signature
        // checks still run afterwards, including required payload inspection.
        for (Path input : inputs) requireOutside(target, input, false);
    }

    private static void requireOutside(Path target, Path path, boolean optional) throws IOException {
        // Some filesystem providers collapse '..' before resolving links.
        // Refuse the ambiguity before either lexical or physical resolution.
        for (Path component : path) {
            if (component.toString().equals(".."))
                throw new IOException("Parent traversal in a maintenance path");
        }
        Path absolute = path.toAbsolutePath();
        // Check the lexical path even when the package has already been removed.
        if (absolute.normalize().startsWith(target) || physicalPath(absolute, optional).startsWith(target))
            throw new IOException("External maintenance runtime required");
    }

    private static Path physicalPath(Path absolute, boolean optional) throws IOException {
        // Unused classpath elements may be absent. Resolve their deepest
        // existing ancestor without recursion or an unbounded ancestor walk.
        // A new file installed by dpkg must not appear inside a redirected
        // classpath entry during the maintenance process.
        var missingNames = new java.util.ArrayDeque<Path>();
        Path current = absolute;
        for (;;) {
            try {
                Path resolved = current.toRealPath();
                for (Path name : missingNames) resolved = resolved.resolve(name);
                return resolved.normalize();
            } catch (java.nio.file.NoSuchFileException missing) {
                if (!optional || !Files.notExists(current, LinkOption.NOFOLLOW_LINKS) || current.getParent() == null)
                    throw missing;
                if (missingNames.size() >= MAX_MISSING_ANCESTORS)
                    throw new IOException("Maintenance classpath ancestor limit exceeded");
                missingNames.addFirst(current.getFileName());
                current = current.getParent();
            }
        }
    }
}
