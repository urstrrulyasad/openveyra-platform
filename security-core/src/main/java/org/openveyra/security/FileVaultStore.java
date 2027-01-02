package org.openveyra.security;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Bounded, atomic persistence for sealed vault envelopes. Private-file creation
 * precedes any write; links, duplicate entries and unsafe read permissions fail closed.
 * Same-user and administrator filesystem access remain outside this boundary.
 */
public final class FileVaultStore {
    public static final String FORMAT_HEADER = "OPENVEYRA-VAULT-V1";
    static final int MAX_BYTES = 1_048_576;
    private static final int MAX_ENTRIES = 128;
    private static final int MAX_ENVELOPE = 65_536;
    private final Path vaultFile;

    public FileVaultStore(Path vaultFile) {
        if (vaultFile == null) throw new IllegalArgumentException("Vault file path required");
        this.vaultFile = vaultFile.toAbsolutePath().normalize();
    }

    public Path vaultFile() { return vaultFile; }

    public void save(Map<String, String> sealedEntries) throws IOException {
        if (sealedEntries == null || sealedEntries.size() > MAX_ENTRIES)
            throw new IllegalArgumentException("Invalid vault entry count");
        for (var entry : sealedEntries.entrySet()) validateEntry(entry.getKey(), entry.getValue());
        StringBuilder content = new StringBuilder(FORMAT_HEADER).append('\n');
        for (var entry : new TreeMap<>(sealedEntries).entrySet()) {
            content.append(entry.getKey()).append('=').append(entry.getValue()).append('\n');
            if (content.length() > MAX_BYTES) throw new IllegalArgumentException("Vault size exceeded");
        }
        writePrivateAtomic(vaultFile, content.toString().getBytes(StandardCharsets.US_ASCII), true);
    }

    public Map<String, String> loadRaw() throws IOException {
        checkPath(vaultFile.getParent(), false);
        if (!Files.exists(vaultFile, LinkOption.NOFOLLOW_LINKS)) return Map.of();
        byte[] bytes = readPrivateBounded(vaultFile, MAX_BYTES);
        // Envelope keys and Base64 are ASCII. Reject non-ASCII and malformed bytes.
        for (byte b : bytes) if ((b & 0x80) != 0) throw new SecurityException("Invalid vault encoding");
        String[] lines = new String(bytes, StandardCharsets.US_ASCII).split("\\r?\\n", -1);
        if (lines.length == 0 || !FORMAT_HEADER.equals(lines[0]))
            throw new SecurityException("Invalid or corrupted vault file header");
        Map<String, String> output = new LinkedHashMap<>();
        for (int i = 1; i < lines.length; i++) {
            if (i == lines.length - 1 && lines[i].isEmpty()) continue;
            int eq = lines[i].indexOf('=');
            if (eq <= 0 || eq == lines[i].length() - 1) throw new SecurityException("Malformed vault entry");
            String key = lines[i].substring(0, eq), value = lines[i].substring(eq + 1);
            try { validateEntry(key, value); }
            catch (IllegalArgumentException e) { throw new SecurityException("Invalid sealed vault entry"); }
            if (output.putIfAbsent(key, value) != null || output.size() > MAX_ENTRIES)
                throw new SecurityException("Duplicate or excessive vault entries");
        }
        return Map.copyOf(output);
    }

    public LocalVault loadInto(SecretKey masterKey, AuditLedger audit) throws IOException, GeneralSecurityException {
        return loadInto(masterKey, audit, fields -> true);
    }

    /** Check the schema against the very same snapshot that is authenticated and returned. */
    public LocalVault loadInto(SecretKey masterKey, AuditLedger audit,
                               java.util.function.Predicate<Set<String>> expectedFields)
            throws IOException, GeneralSecurityException {
        var entries = loadRaw();
        if (!expectedFields.test(Set.copyOf(entries.keySet())))
            throw new SecurityException("Unexpected vault fields");
        LocalVault vault = new LocalVault(masterKey, audit);
        for (Map.Entry<String, String> entry : entries.entrySet()) {
            String[] parts = entry.getKey().split("/", 2);
            vault.importScopedSealed(parts[0], parts[1], entry.getValue());
            vault.verifyScopedSealed(parts[0], parts[1]);
        }
        return vault;
    }

    private static void validateEntry(String key, String envelope) {
        if (key == null || !key.matches("[a-zA-Z0-9_.-]{1,48}/[a-zA-Z0-9_.-]{1,64}"))
            throw new IllegalArgumentException("Invalid vault entry key");
        if (envelope == null || !envelope.startsWith(LocalVault.ENVELOPE_PREFIX)
                || envelope.length() > MAX_ENVELOPE)
            throw new IllegalArgumentException("Only bounded sealed v1 envelopes may be persisted");
        String encoded = envelope.substring(LocalVault.ENVELOPE_PREFIX.length());
        byte[] decoded = Base64.getDecoder().decode(encoded);
        if (decoded.length < 28 || !Base64.getEncoder().encodeToString(decoded).equals(encoded))
            throw new IllegalArgumentException("Invalid sealed envelope");
    }

    static byte[] readPrivateBounded(Path path, int maximum) throws IOException {
        requirePrivateRegular(path);
        if (Files.size(path) > maximum) throw new SecurityException("Protected file is oversized");
        try (var input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            byte[] bytes = input.readNBytes(maximum + 1);
            if (bytes.length > maximum) throw new SecurityException("Protected file is oversized");
            return bytes;
        }
    }

    /** Shared with OS-protected key blobs; contents are already encrypted. */
    static void writePrivateAtomic(Path file, byte[] bytes, boolean replace) throws IOException {
        if (bytes == null || bytes.length > MAX_BYTES) throw new IllegalArgumentException("Protected file size exceeded");
        Path parent = file.getParent();
        checkPath(parent, true);
        if (Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            requirePrivateRegular(file);
            if (!replace) throw new SecurityException("Protected file already exists");
        }
        Path tmp;
        try {
            tmp = Files.createTempFile(parent, ".openveyra-protected-", ".tmp",
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        } catch (UnsupportedOperationException e) {
            // Windows creates an empty random file, then restricts ACL before writing.
            tmp = Files.createTempFile(parent, ".openveyra-protected-", ".tmp");
        }
        try {
            restrictOwnerOnly(tmp);
            requirePrivateRegular(tmp);
            try (FileChannel channel = FileChannel.open(tmp, StandardOpenOption.WRITE,
                    StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS)) {
                var buffer = java.nio.ByteBuffer.wrap(bytes);
                while (buffer.hasRemaining()) channel.write(buffer);
                channel.force(true);
            }
            // No non-atomic replacement fallback. The private directory must
            // support atomic same-volume moves or persistence fails closed.
            if (replace) Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            else Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE);
            requirePrivateRegular(file);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    static void checkPath(Path parent, boolean create) throws IOException {
        if (parent == null) throw new SecurityException("Protected parent directory required");
        // Reject existing symlink components before creating missing directories.
        Path current = parent.getRoot();
        for (Path component : parent) {
            current = current.resolve(component);
            if (Files.exists(current, LinkOption.NOFOLLOW_LINKS) && Files.isSymbolicLink(current))
                throw new SecurityException("Protected path traverses a symbolic link");
        }
        if (create && !Files.exists(parent, LinkOption.NOFOLLOW_LINKS)) {
            try { Files.createDirectories(parent, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))); }
            catch (UnsupportedOperationException e) { Files.createDirectories(parent); }
        }
        if (!Files.exists(parent, LinkOption.NOFOLLOW_LINKS)) return;
        if (!Files.isDirectory(parent, LinkOption.NOFOLLOW_LINKS))
            throw new SecurityException("Protected parent is not a directory");
        try {
            Set<PosixFilePermission> perms = Files.getPosixFilePermissions(parent, LinkOption.NOFOLLOW_LINKS);
            if (perms.contains(PosixFilePermission.GROUP_WRITE) || perms.contains(PosixFilePermission.OTHERS_WRITE))
                throw new SecurityException("Protected parent is writable by other users");
        } catch (UnsupportedOperationException ignored) {
            // On Windows the per-file owner ACL is verified. The containing
            // directory is assumed to be controlled by the trusted OS user.
        }
    }

    /** Metadata only. Unknown accessibility must never be reported as absence. */
    public static boolean privateFilePresent(Path file) throws IOException {
        Path path = file.toAbsolutePath().normalize();
        checkPath(path.getParent(), false);
        if (Files.notExists(path, LinkOption.NOFOLLOW_LINKS)) return false;
        requirePrivateRegular(path);
        return true;
    }

    static void requirePrivateRegular(Path file) throws IOException {
        if (Files.isSymbolicLink(file) || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS))
            throw new SecurityException("Protected file must be a regular non-symlink");
        requireSingleLink(file);
        try {
            Set<PosixFilePermission> perms = Files.getPosixFilePermissions(file, LinkOption.NOFOLLOW_LINKS);
            if (!perms.contains(PosixFilePermission.OWNER_READ) || perms.stream()
                    .anyMatch(p -> p != PosixFilePermission.OWNER_READ && p != PosixFilePermission.OWNER_WRITE))
                throw new SecurityException("Protected file permissions must be owner-only");
            return;
        } catch (UnsupportedOperationException ignored) {
            // Windows ACL fallback.
        }
        AclFileAttributeView acl = Files.getFileAttributeView(file, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (acl == null) throw new SecurityException("Private file permissions unavailable");
        UserPrincipal owner = acl.getOwner();
        List<AclEntry> entries = acl.getAcl();
        if (entries.isEmpty() || entries.stream().anyMatch(entry ->
                entry.type() == AclEntryType.ALLOW && !entry.principal().equals(owner)))
            throw new SecurityException("Protected file ACL must be owner-only");
    }

    private static void requireSingleLink(Path file) throws IOException {
        try {
            Object count = Files.getAttribute(file, "unix:nlink", LinkOption.NOFOLLOW_LINKS);
            if (count instanceof Number n && n.longValue() != 1) throw new SecurityException("Protected file has multiple links");
        } catch (UnsupportedOperationException | IllegalArgumentException ignored) {
            // Windows does not expose unix:nlink. Per-file ACLs still apply.
        }
    }

    public static void restrictOwnerOnly(Path file) throws IOException {
        if (Files.isSymbolicLink(file) || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS))
            throw new SecurityException("Refusing permissions change on unsafe file");
        requireSingleLink(file);
        try {
            Files.setPosixFilePermissions(file, EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
            return;
        } catch (UnsupportedOperationException ignored) {
            // Windows ACL fallback.
        }
        AclFileAttributeView acl = Files.getFileAttributeView(file, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (acl == null) throw new SecurityException("Private file permissions unavailable");
        AclEntry entry = AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(acl.getOwner())
                .setPermissions(EnumSet.allOf(AclEntryPermission.class)).build();
        acl.setAcl(List.of(entry));
    }
}
