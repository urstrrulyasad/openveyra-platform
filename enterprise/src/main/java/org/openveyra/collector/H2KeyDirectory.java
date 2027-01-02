package org.openveyra.collector;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

/** Explicit Linux key slot for service identities without a writable home. */
final class H2KeyDirectory {
    private H2KeyDirectory() {}

    static Path select(String raw, boolean create, Path... separate) throws IOException {
        return selectSlot("openveyra-h2.key", raw, create, separate);
    }

    static Path selectConfig(String raw, boolean create, Path... separate) throws IOException {
        return selectSlot("openveyra-config.key", raw, create, separate);
    }

    // File names are fixed by the recovery subsystem, never supplied by the operator.
    private static Path selectSlot(String slot, String raw, boolean create, Path... separate) throws IOException {
        if (!"Linux".equals(System.getProperty("os.name")) || raw.isBlank() || raw.length() > 4096
                || raw.chars().anyMatch(c -> c < 32)) throw refused();
        Path dir = Path.of(raw);
        if (!dir.isAbsolute() || dir.getParent() == null || !dir.normalize().equals(dir)) throw refused();
        // Use the kernel's process identity, not a username supplied via JVM options.
        int owner = (int) Files.getAttribute(Path.of("/proc/self"), "unix:uid");
        if (owner == 0) throw refused();
        for (Path p = dir; p != null; p = p.getParent()) {
            var a = Files.readAttributes(p,"unix:isDirectory,mode,uid", NOFOLLOW_LINKS);
            int mode = (int) a.get("mode"), uid = (int) a.get("uid");
            if (!(boolean) a.get("isDirectory")) throw refused();
            if (p.equals(dir)) {
                if (uid != owner || (mode & 07777) != 0700) throw refused();
            } else if ((uid != owner && uid != 0)
                    || ((mode & 0022) != 0 && (mode & 01000) == 0)) throw refused();
        }
        if (!dir.toRealPath().equals(dir)) throw refused();
        for (Path path : separate) {
            if (path == null) continue;
            Path bound = path.toAbsolutePath().normalize();
            if (bound.startsWith(dir) || dir.startsWith(bound)) throw refused();
        }
        Path key = dir.resolve(slot);
        if (!create || !Files.notExists(key, NOFOLLOW_LINKS)) {
            var a = Files.readAttributes(key, "unix:isRegularFile,mode,uid,nlink", NOFOLLOW_LINKS);
            if (!(boolean) a.get("isRegularFile") || (int) a.get("uid") != owner
                    || (int) a.get("nlink") != 1 || ((int) a.get("mode") & 07777) != 0600) throw refused();
        }
        return key;
    }

    private static IOException refused() { return new IOException("Private recovery key directory required"); }
}
