package org.openveyra.cli;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;

/** Admit only confirmed absence of a retained payload, during explicit native recovery.
 * The caller has already checked the manifest in the same protected directory.
 * The signed store still decides which payload is required by the pending floor. */
final class RetainedPackagePath {
    @FunctionalInterface
    interface Protection { Path verify(Path path) throws IOException; }

    private RetainedPackagePath() {}

    static Path require(Path path, boolean allowAbsent, Protection protection) throws IOException {
        if (allowAbsent && Files.notExists(path, LinkOption.NOFOLLOW_LINKS)) {
            // Missing directories are not an optional missing payload. Confirm
            // the original manifest and its protected ancestors still exist.
            protection.verify(path.resolveSibling("manifest.txt"));
            if (Files.notExists(path, LinkOption.NOFOLLOW_LINKS)) return path;
        }
        return protection.verify(path);
    }
}
