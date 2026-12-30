package org.openveyra.security;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Snapshot, SHA-256 verification, and atomic restore manager for configs, policies, and embedded DB files.
 */
public final class RecoveryManager {
    private static final String MANIFEST = "SNAPSHOT.SHA256";

    private RecoveryManager() {}

    public static Map<String, String> createSnapshot(Path snapshotDir, List<Path> files) throws IOException {
        Files.createDirectories(snapshotDir);
        Map<String, String> manifest = new LinkedHashMap<>();
        StringBuilder lines = new StringBuilder();
        for (Path src : files) {
            if (!Files.isRegularFile(src, LinkOption.NOFOLLOW_LINKS)) {
                throw new IllegalArgumentException("Snapshot source missing or not a regular file: " + src.getFileName());
            }
            String name = src.getFileName().toString();
            if (!name.matches("[a-zA-Z0-9_.-]{1,128}")) {
                throw new IllegalArgumentException("Unsafe snapshot filename: " + name);
            }
            Path dst = snapshotDir.resolve(name);
            Files.copy(src, dst, StandardCopyOption.REPLACE_EXISTING);
            String sha = sha256(dst);
            manifest.put(name, sha);
            lines.append(sha).append("  ").append(name).append('\n');
        }
        Files.writeString(snapshotDir.resolve(MANIFEST), lines.toString(), StandardCharsets.UTF_8);
        return manifest;
    }

    public static boolean verifySnapshot(Path snapshotDir) throws IOException {
        Path manifestFile = snapshotDir.resolve(MANIFEST);
        if (!Files.isRegularFile(manifestFile, LinkOption.NOFOLLOW_LINKS)) {
            return false;
        }
        List<String> lines = Files.readAllLines(manifestFile, StandardCharsets.UTF_8);
        if (lines.isEmpty()) {
            return false;
        }
        for (String line : lines) {
            if (line.isBlank()) continue;
            String[] parts = line.split("  ", 2);
            if (parts.length != 2 || !parts[1].matches("[a-zA-Z0-9_.-]{1,128}")) {
                return false;
            }
            Path f = snapshotDir.resolve(parts[1]);
            if (!Files.isRegularFile(f, LinkOption.NOFOLLOW_LINKS)) {
                return false;
            }
            String actual = sha256(f);
            if (!MessageDigest.isEqual(actual.getBytes(StandardCharsets.UTF_8), parts[0].toLowerCase().getBytes(StandardCharsets.UTF_8))) {
                return false;
            }
        }
        return true;
    }

    public static void restoreSnapshot(Path snapshotDir, Path targetDir) throws IOException {
        if (!verifySnapshot(snapshotDir)) {
            throw new SecurityException("Snapshot integrity verification failed; refusing restore");
        }
        Files.createDirectories(targetDir);
        for (String line : Files.readAllLines(snapshotDir.resolve(MANIFEST), StandardCharsets.UTF_8)) {
            if (line.isBlank()) continue;
            String name = line.split("  ", 2)[1];
            Path src = snapshotDir.resolve(name);
            Path dst = targetDir.resolve(name);
            Path tmp = targetDir.resolve("." + name + ".restore.tmp");
            Files.copy(src, tmp, StandardCopyOption.REPLACE_EXISTING);
            Files.move(tmp, dst, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    static String sha256(Path file) throws IOException {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
                byte[] buf = new byte[16384];
                int n;
                while ((n = in.read(buf)) != -1) {
                    md.update(buf, 0, n);
                }
            }
            return HexFormat.of().formatHex(md.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
