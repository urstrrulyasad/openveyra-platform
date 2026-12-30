package org.openveyra.security;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.SecretKey;

/**
 * Snapshot, HMAC-SHA256 authenticated manifest, symlink/path-traversal protection,
 * and atomic restore manager for configs, policies, and embedded H2 DB files.
 */
public final class RecoveryManager {
    private static final String MANIFEST = "SNAPSHOT.SHA256";
    private static final String HMAC_FILE = "SNAPSHOT.HMAC";

    private RecoveryManager() {}

    public static Map<String, String> createSnapshot(Path snapshotDir, List<Path> files) throws IOException {
        return createAuthenticatedSnapshot(snapshotDir, files, null);
    }

    public static Map<String, String> createAuthenticatedSnapshot(Path snapshotDir, List<Path> files, SecretKey macKey) throws IOException {
        Files.createDirectories(snapshotDir);
        Map<String, String> manifest = new LinkedHashMap<>();
        StringBuilder lines = new StringBuilder();
        for (Path src : files) {
            if (!Files.isRegularFile(src, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(src)) {
                throw new IllegalArgumentException("Snapshot source missing, symlink, or not a regular file");
            }
            String name = src.getFileName().toString();
            if (!name.matches("[a-zA-Z0-9_.-]{1,128}")) {
                throw new IllegalArgumentException("Unsafe snapshot filename: " + name);
            }
            Path dst = snapshotDir.resolve(name).normalize();
            if (!dst.startsWith(snapshotDir.toAbsolutePath().normalize())) {
                throw new SecurityException("Snapshot destination escapes directory");
            }
            Files.copy(src, dst, StandardCopyOption.REPLACE_EXISTING);
            String sha = sha256(dst);
            manifest.put(name, sha);
            lines.append(sha).append("  ").append(name).append('\n');
        }
        byte[] manifestBytes = lines.toString().getBytes(StandardCharsets.UTF_8);
        Files.write(snapshotDir.resolve(MANIFEST), manifestBytes);
        if (macKey != null) {
            Files.writeString(snapshotDir.resolve(HMAC_FILE), hmacSha256(macKey, manifestBytes), StandardCharsets.UTF_8);
        }
        return manifest;
    }

    public static boolean verifySnapshot(Path snapshotDir) throws IOException {
        return verifyAuthenticatedSnapshot(snapshotDir, null);
    }

    /** When macKey is provided, verifies both HMAC-SHA256 manifest authenticity and per-file SHA-256 digests. */
    public static boolean verifyAuthenticatedSnapshot(Path snapshotDir, SecretKey macKey) throws IOException {
        Path root = snapshotDir.toAbsolutePath().normalize();
        Path manifestFile = root.resolve(MANIFEST);
        if (!Files.isRegularFile(manifestFile, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(manifestFile)) {
            return false;
        }
        byte[] manifestBytes = Files.readAllBytes(manifestFile);
        if (macKey != null) {
            Path macFile = root.resolve(HMAC_FILE);
            if (!Files.isRegularFile(macFile, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(macFile)) {
                return false;
            }
            String expectedMac = Files.readString(macFile, StandardCharsets.UTF_8).trim().toLowerCase();
            String actualMac = hmacSha256(macKey, manifestBytes);
            if (!MessageDigest.isEqual(actualMac.getBytes(StandardCharsets.UTF_8), expectedMac.getBytes(StandardCharsets.UTF_8))) {
                return false;
            }
        }
        List<String> lines = List.of(new String(manifestBytes, StandardCharsets.UTF_8).split("\\R"));
        int verifiedCount = 0;
        for (String line : lines) {
            if (line.isBlank()) continue;
            String[] parts = line.split("  ", 2);
            if (parts.length != 2 || !parts[1].matches("[a-zA-Z0-9_.-]{1,128}")) {
                return false;
            }
            Path f = root.resolve(parts[1]).normalize();
            if (!f.startsWith(root) || !Files.isRegularFile(f, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(f)) {
                return false;
            }
            String actual = sha256(f);
            if (!MessageDigest.isEqual(actual.getBytes(StandardCharsets.UTF_8), parts[0].toLowerCase().getBytes(StandardCharsets.UTF_8))) {
                return false;
            }
            verifiedCount++;
        }
        return verifiedCount > 0;
    }

    public static void restoreSnapshot(Path snapshotDir, Path targetDir) throws IOException {
        restoreAuthenticatedSnapshot(snapshotDir, targetDir, null);
    }

    public static void restoreAuthenticatedSnapshot(Path snapshotDir, Path targetDir, SecretKey macKey) throws IOException {
        if (!verifyAuthenticatedSnapshot(snapshotDir, macKey)) {
            throw new SecurityException("Snapshot authenticity or integrity verification failed; refusing restore");
        }
        Path targetRoot = targetDir.toAbsolutePath().normalize();
        Files.createDirectories(targetRoot);
        for (String line : Files.readAllLines(snapshotDir.resolve(MANIFEST), StandardCharsets.UTF_8)) {
            if (line.isBlank()) continue;
            String name = line.split("  ", 2)[1];
            Path src = snapshotDir.resolve(name);
            Path dst = targetRoot.resolve(name).normalize();
            if (!dst.startsWith(targetRoot)) {
                throw new SecurityException("Restore path escapes destination directory");
            }
            Path tmp = targetRoot.resolve("." + name + ".restore.tmp");
            Files.copy(src, tmp, StandardCopyOption.REPLACE_EXISTING);
            Files.move(tmp, dst, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static String hmacSha256(SecretKey key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(key);
            return HexFormat.of().formatHex(mac.doFinal(data));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 unavailable", e);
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
