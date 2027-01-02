package org.openveyra.security;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import javax.crypto.Mac;
import javax.crypto.SecretKey;

/**
 * Create-only snapshots and restores. Verify the manifest once, stage verified
 * copies privately, then publish a complete directory using a same-volume atomic move.
 * No live database copy or overwrite, and no authentication claim without a MAC key.
 */
public final class RecoveryManager {
    private static final String MANIFEST = "SNAPSHOT.SHA256";
    private static final String HMAC_FILE = "SNAPSHOT.HMAC";
    private static final int MAX_FILES = 128;
    private static final int MAX_MANIFEST = 32 * 1024;
    private static final LinkOption NOFOLLOW = LinkOption.NOFOLLOW_LINKS;

    private RecoveryManager() {}

    public static Map<String, String> createSnapshot(Path snapshotDir, List<Path> files) throws IOException {
        return createAuthenticatedSnapshot(snapshotDir, files, null);
    }

    public static Map<String, String> createAuthenticatedSnapshot(Path snapshotDir, List<Path> files, SecretKey macKey) throws IOException {
        return create(snapshotDir, files, macKey).files();
    }

    private record Created(Map<String,String> files, String id) {}

    /** Opaque ID for separately selecting the intended authenticated file set. */
    public static String createPinnedSnapshot(Path snapshotDir, List<Path> files, SecretKey key) throws IOException {
        if (key == null) throw new SecurityException("Snapshot key required");
        return create(snapshotDir, files, key).id();
    }

    private static Created create(Path snapshotDir, List<Path> files, SecretKey macKey) throws IOException {
        if (files == null || files.isEmpty() || files.size() > MAX_FILES)
            throw new IllegalArgumentException("Invalid snapshot source count");
        Path target = newDestination(snapshotDir);
        Set<String> names = new HashSet<>();
        List<Path> sources = new ArrayList<>();
        for (Path file : files) {
            Path source = file.toAbsolutePath().normalize();
            FileVaultStore.checkPath(source.getParent(), false);
            String name = source.getFileName().toString();
            if (!safeName(name) || !names.add(name.toLowerCase(Locale.ROOT)) || !Files.isRegularFile(source, NOFOLLOW))
                throw new SecurityException("Unsafe, duplicate or non-regular snapshot source");
            sources.add(source);
        }
        Map<String, String> manifest = new LinkedHashMap<>();
        Path staging = createPrivateWorkspace(target.getParent());
        try {
            StringBuilder lines = new StringBuilder();
            for (Path source : sources) {
                String name = source.getFileName().toString();
                Path dst = staging.resolve(name);
                copyPrivate(source, dst);
                String sha = sha256(dst);
                manifest.put(name, sha);
                lines.append(sha).append("  ").append(name).append('\n');
            }
            byte[] manifestBytes = lines.toString().getBytes(StandardCharsets.US_ASCII);
            writePrivate(staging.resolve(MANIFEST), manifestBytes);
            String id = macKey == null ? null : hmacSha256(macKey, manifestBytes);
            if (id != null) writePrivate(staging.resolve(HMAC_FILE), id.getBytes(StandardCharsets.US_ASCII));
            publishNewDirectory(staging, target);
            return new Created(Map.copyOf(manifest), id);
        } finally {
            deleteWorkspace(staging);
        }
    }

    public static boolean verifySnapshot(Path snapshotDir) throws IOException {
        return verifyAuthenticatedSnapshot(snapshotDir, null);
    }

    public static boolean verifyAuthenticatedSnapshot(Path snapshotDir, SecretKey macKey) throws IOException {
        return verify(snapshotDir, macKey, null);
    }

    public static boolean verifyPinnedSnapshot(Path snapshotDir, SecretKey key, String id) throws IOException {
        requireSelection(key,id);
        return verify(snapshotDir, key, id);
    }

    private static void requireSelection(SecretKey key, String id) {
        if (key == null || id == null || !id.matches("[0-9a-f]{64}"))
            throw new SecurityException("Expected snapshot key and selected ID");
    }

    private static boolean verify(Path snapshotDir, SecretKey macKey, String id) throws IOException {
        try {
            Path root = snapshotRoot(snapshotDir);
            for (var entry : readManifest(root, macKey, id).entrySet())
                if (!digestEqual(sha256(root.resolve(entry.getKey())), entry.getValue())) return false;
            return true;
        } catch (SecurityException | IllegalArgumentException e) {
            return false;
        }
    }

    public static void restoreSnapshot(Path snapshotDir, Path targetDir) throws IOException {
        restoreAuthenticatedSnapshot(snapshotDir, targetDir, null);
    }

    public static void restoreAuthenticatedSnapshot(Path snapshotDir, Path targetDir, SecretKey macKey) throws IOException {
        restore(snapshotDir, targetDir, macKey, null);
    }

    public static void restorePinnedSnapshot(Path snapshotDir, Path targetDir, SecretKey key, String id) throws IOException {
        requireSelection(key,id);
        Path parent = targetDir.toAbsolutePath().normalize().getParent();
        if (parent == null || !Files.isDirectory(parent, NOFOLLOW)
                || !parent.toRealPath().equals(parent.toRealPath(NOFOLLOW))
                || parent.toRealPath().startsWith(snapshotDir.toRealPath()))
            throw new SecurityException("Expected separate protected restore parent");
        restore(snapshotDir, targetDir, key, id);
    }

    private static void restore(Path snapshotDir, Path targetDir, SecretKey macKey, String id) throws IOException {
        Path root = snapshotRoot(snapshotDir);
        // Keep the exact authenticated manifest in memory; never reread it after verification.
        Map<String, String> manifest = readManifest(root, macKey, id);
        Path requested = targetDir.toAbsolutePath().normalize();
        requireSeparateRestoreParent(root, requested.getParent());
        Path target = newDestination(requested);
        Path staging = createPrivateWorkspace(target.getParent());
        try {
            for (var entry : manifest.entrySet()) {
                Path dst = staging.resolve(entry.getKey());
                copyPrivate(root.resolve(entry.getKey()), dst);
                // Verify the actual staged bytes, not just the original source read.
                if (!digestEqual(sha256(dst), entry.getValue()))
                    throw new SecurityException("Snapshot integrity verification failed; refusing restore");
            }
            publishNewDirectory(staging, target);
        } finally {
            deleteWorkspace(staging);
        }
    }

    /**
     * Check the restore workspace parent without creating anything. An
     * unpinned restore may create missing external parents, so resolve the
     * nearest existing ancestor before any directory creation. Never admit
     * a destination or scratch workspace inside its source snapshot.
     */
    public static void requireSeparateRestoreParent(Path snapshotDir, Path parent) throws IOException {
        Path root = snapshotRoot(snapshotDir);
        if (parent == null) throw new SecurityException("Expected separate protected restore parent");
        Path normalized = parent.toAbsolutePath().normalize();
        if (normalized.startsWith(root)) throw new SecurityException("Expected separate protected restore parent");
        FileVaultStore.checkPath(normalized, false);
        Path existing = normalized;
        while (existing != null && Files.notExists(existing, NOFOLLOW)) existing = existing.getParent();
        if (existing == null || !Files.isDirectory(existing, NOFOLLOW)
                || existing.toRealPath().startsWith(root.toRealPath()))
            throw new SecurityException("Expected separate protected restore parent");
    }

    private static Path snapshotRoot(Path path) throws IOException {
        Path root = path.toAbsolutePath().normalize();
        FileVaultStore.checkPath(root, false);
        if (!Files.isDirectory(root, NOFOLLOW)) throw new SecurityException("Snapshot directory unavailable");
        return root;
    }

    private static Map<String, String> readManifest(Path root, SecretKey macKey, String selectedId) throws IOException {
        byte[] manifestBytes = readBounded(root.resolve(MANIFEST), MAX_MANIFEST);
        // Do not silently downgrade an authenticated snapshot to integrity-only verification.
        boolean hasMac = Files.exists(root.resolve(HMAC_FILE), NOFOLLOW);
        if (macKey == null && hasMac) throw new SecurityException("Authenticated snapshot requires its MAC key");
        if (macKey != null) {
            String expected = new String(readBounded(root.resolve(HMAC_FILE), 64), StandardCharsets.US_ASCII);
            if (!expected.matches("[0-9a-f]{64}") || !digestEqual(hmacSha256(macKey, manifestBytes), expected)
                    || (selectedId != null && !digestEqual(expected, selectedId)))
                throw new SecurityException("Snapshot authentication failed");
        }
        for (byte b : manifestBytes) if ((b & 0x80) != 0) throw new SecurityException("Invalid manifest encoding");
        String body = new String(manifestBytes, StandardCharsets.US_ASCII);
        if (!body.endsWith("\n")) throw new SecurityException("Incomplete snapshot manifest");
        Map<String, String> manifest = new LinkedHashMap<>();
        Set<String> folded = new HashSet<>();
        for (String line : body.substring(0, body.length() - 1).split("\n", -1)) {
            String[] parts = line.split("  ", -1);
            if (parts.length != 2 || !parts[0].matches("[0-9a-f]{64}") || !safeName(parts[1])
                    || !folded.add(parts[1].toLowerCase(Locale.ROOT)) || manifest.size() >= MAX_FILES)
                throw new SecurityException("Invalid or duplicate snapshot manifest entry");
            if (!Files.isRegularFile(root.resolve(parts[1]), NOFOLLOW))
                throw new SecurityException("Snapshot payload is missing or is not a regular file");
            manifest.put(parts[1], parts[0]);
        }
        if (manifest.isEmpty()) throw new SecurityException("Empty snapshot manifest");
        // Refuse unexpected files or directories, rather than silently ignoring unverified payloads.
        try (var entries = Files.list(root)) {
            if (entries.filter(p -> !manifest.containsKey(p.getFileName().toString())
                    && !p.getFileName().toString().equals(MANIFEST)
                    && !(hasMac && p.getFileName().toString().equals(HMAC_FILE))).findAny().isPresent())
                throw new SecurityException("Snapshot contains unlisted payloads");
        }
        return manifest;
    }

    private static boolean safeName(String name) {
        if (!name.matches("[a-zA-Z0-9_.-]{1,128}") || name.endsWith(".")
                || name.equalsIgnoreCase(MANIFEST) || name.equalsIgnoreCase(HMAC_FILE)) return false;
        String base = name.split("\\.", 2)[0].toUpperCase(Locale.ROOT);
        return !base.matches("CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]");
    }

    private static Path newDestination(Path path) throws IOException {
        Path target = path.toAbsolutePath().normalize();
        if (target.getParent() == null || target.getFileName() == null)
            throw new SecurityException("A new directory is required");
        FileVaultStore.checkPath(target.getParent(), true);
        if (Files.exists(target, NOFOLLOW)) throw new SecurityException("Refusing to replace an existing directory");
        return target;
    }

    /** Creates a new owner-only staging directory under a trusted local parent. */
    public static Path createPrivateWorkspace(Path parent) throws IOException {
        Path root = parent.toAbsolutePath().normalize();
        FileVaultStore.checkPath(root, true);
        Path stage;
        try {
            stage = Files.createTempDirectory(root, ".openveyra-recovery-",
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        } catch (UnsupportedOperationException e) {
            stage = Files.createTempDirectory(root, ".openveyra-recovery-");
        }
        try {
            restrictDirectory(stage);
            return stage;
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(stage);
            throw e;
        }
    }

    private static void restrictDirectory(Path directory) throws IOException {
        try {
            Files.setPosixFilePermissions(directory, EnumSet.of(PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE));
        } catch (UnsupportedOperationException e) {
            AclFileAttributeView acl = Files.getFileAttributeView(directory, AclFileAttributeView.class, NOFOLLOW);
            if (acl == null) throw new SecurityException("Private staging permissions unavailable");
            var owner = acl.getOwner();
            acl.setAcl(List.of(AclEntry.newBuilder().setType(AclEntryType.ALLOW)
                    .setPrincipal(owner).setPermissions(EnumSet.allOf(AclEntryPermission.class))
                    .setFlags(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT).build()));
            if (acl.getAcl().stream().anyMatch(entry -> entry.type() == AclEntryType.ALLOW
                    && !entry.principal().equals(owner)))
                throw new SecurityException("Private staging ACL unavailable");
        }
    }

    /**
     * Publishes only a freshly staged sibling directory. Competing OpenVeyra publishers
     * serialize through an exclusive marker. No non-atomic move or overwrite fallback.
     * The parent must be controlled by the local OS principal; a hostile same-user/admin
     * filesystem actor and power-loss durability are outside this boundary.
     */
    public static void publishNewDirectory(Path staging, Path destination) throws IOException {
        Path target = newDestination(destination);
        Path stage = staging.toAbsolutePath().normalize();
        if (!stage.getParent().equals(target.getParent()) || !Files.isDirectory(stage, NOFOLLOW)
                || !stage.getFileName().toString().startsWith(".openveyra-recovery-"))
            throw new SecurityException("Expected a local private staging directory");
        Path marker = target.resolveSibling("." + target.getFileName() + ".openveyra-publishing");
        Files.createFile(marker);
        try {
            if (Files.exists(target, NOFOLLOW)) throw new SecurityException("Destination already exists");
            Files.move(stage, target, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(marker);
        }
    }

    private static void copyPrivate(Path source, Path target) throws IOException {
        if (!Files.isRegularFile(source, NOFOLLOW)) throw new SecurityException("Unsafe snapshot payload");
        // The freshly created directory is private before any plaintext is copied.
        try (InputStream input = Files.newInputStream(source, NOFOLLOW)) {
            Files.copy(input, target);
        }
        FileVaultStore.restrictOwnerOnly(target);
    }

    private static void writePrivate(Path path, byte[] content) throws IOException {
        Files.write(path, content, java.nio.file.StandardOpenOption.CREATE_NEW);
        FileVaultStore.restrictOwnerOnly(path);
    }

    private static byte[] readBounded(Path path, int maximum) throws IOException {
        if (!Files.isRegularFile(path, NOFOLLOW) || Files.size(path) > maximum)
            throw new SecurityException("Missing or oversized snapshot manifest");
        try (InputStream input = Files.newInputStream(path, NOFOLLOW)) {
            byte[] result = input.readNBytes(maximum + 1);
            if (result.length > maximum) throw new SecurityException("Oversized snapshot manifest");
            return result;
        }
    }

    private static void deleteWorkspace(Path path) throws IOException {
        if (!Files.exists(path, NOFOLLOW)) return;
        try (var walk = Files.walk(path)) {
            for (Path entry : walk.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(entry);
        }
    }

    private static boolean digestEqual(String actual, String expected) {
        return MessageDigest.isEqual(actual.getBytes(StandardCharsets.US_ASCII), expected.getBytes(StandardCharsets.US_ASCII));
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
            try (InputStream in = Files.newInputStream(file, NOFOLLOW)) {
                byte[] buf = new byte[16384];
                int n;
                while ((n = in.read(buf)) != -1) md.update(buf, 0, n);
            }
            return HexFormat.of().formatHex(md.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
