package org.openveyra.security;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.UserPrincipal;
import java.security.GeneralSecurityException;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Atomic file-backed persistence for {@link LocalVault} sealed {@code v1:} envelopes.
 * Enforces owner-only POSIX {@code 0600} permissions (or Windows owner-only ACLs),
 * rejects symlinks, and never writes plaintext secrets or master keys to disk.
 */
public final class FileVaultStore {
    public static final String FORMAT_HEADER = "OPENVEYRA-VAULT-V1";
    private final Path vaultFile;

    public FileVaultStore(Path vaultFile) {
        if (vaultFile == null) {
            throw new IllegalArgumentException("Vault file path required");
        }
        this.vaultFile = vaultFile.toAbsolutePath().normalize();
    }

    public Path vaultFile() {
        return vaultFile;
    }

    /** Atomically writes sealed envelopes (scope/name=v1:<base64>) with owner-only file permissions. */
    public void save(Map<String, String> sealedEntries) throws IOException {
        Path parent = vaultFile.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        if (Files.exists(vaultFile, LinkOption.NOFOLLOW_LINKS) && Files.isSymbolicLink(vaultFile)) {
            throw new SecurityException("Refusing to write vault through symbolic link");
        }
        Map<String, String> sorted = new TreeMap<>(sealedEntries);
        StringBuilder sb = new StringBuilder();
        sb.append(FORMAT_HEADER).append('\n');
        for (Map.Entry<String, String> e : sorted.entrySet()) {
            String key = e.getKey();
            String envelope = e.getValue();
            if (key == null || !key.matches("[a-zA-Z0-9_.-]{1,48}/[a-zA-Z0-9_.-]{1,64}")) {
                throw new IllegalArgumentException("Invalid vault entry key: " + key);
            }
            if (envelope == null || !envelope.startsWith(LocalVault.ENVELOPE_PREFIX)) {
                throw new IllegalArgumentException("Only sealed v1: envelopes may be persisted");
            }
            sb.append(key).append('=').append(envelope).append('\n');
        }
        Path tmp = vaultFile.resolveSibling("." + vaultFile.getFileName() + ".tmp");
        Files.writeString(tmp, sb.toString(), StandardCharsets.UTF_8);
        restrictOwnerOnly(tmp);
        try {
            Files.move(tmp, vaultFile, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException ex) {
            Files.move(tmp, vaultFile, StandardCopyOption.REPLACE_EXISTING);
        }
        restrictOwnerOnly(vaultFile);
    }

    /** Loads sealed envelopes from disk into a {@link LocalVault}, rejecting symlinks or malformed headers. */
    public Map<String, String> loadRaw() throws IOException {
        if (!Files.exists(vaultFile, LinkOption.NOFOLLOW_LINKS)) {
            return Map.of();
        }
        if (Files.isSymbolicLink(vaultFile) || !Files.isRegularFile(vaultFile, LinkOption.NOFOLLOW_LINKS)) {
            throw new SecurityException("Vault file must be a regular non-symlink file");
        }
        List<String> lines = Files.readAllLines(vaultFile, StandardCharsets.UTF_8);
        if (lines.isEmpty() || !FORMAT_HEADER.equals(lines.get(0))) {
            throw new SecurityException("Invalid or corrupted vault file header");
        }
        Map<String, String> out = new LinkedHashMap<>();
        for (int i = 1; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.isBlank()) continue;
            int eq = line.indexOf('=');
            if (eq <= 0 || eq >= line.length() - 1) {
                throw new SecurityException("Malformed vault entry at line " + (i + 1));
            }
            String key = line.substring(0, eq);
            String val = line.substring(eq + 1);
            if (!key.matches("[a-zA-Z0-9_.-]{1,48}/[a-zA-Z0-9_.-]{1,64}") || !val.startsWith(LocalVault.ENVELOPE_PREFIX)) {
                throw new SecurityException("Invalid vault entry format at line " + (i + 1));
            }
            out.put(key, val);
        }
        return out;
    }

    public LocalVault loadInto(SecretKey masterKey, AuditLedger audit) throws IOException, GeneralSecurityException {
        LocalVault vault = new LocalVault(masterKey, audit);
        for (Map.Entry<String, String> e : loadRaw().entrySet()) {
            String[] parts = e.getKey().split("/", 2);
            vault.importScopedSealed(parts[0], parts[1], e.getValue());
        }
        return vault;
    }

    public static void restrictOwnerOnly(Path file) throws IOException {
        try {
            Set<PosixFilePermission> perms = EnumSet.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE
            );
            Files.setPosixFilePermissions(file, perms);
            return;
        } catch (UnsupportedOperationException ignored) {
            // Windows ACL fallback below.
        }
        AclFileAttributeView aclView = Files.getFileAttributeView(file, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (aclView != null) {
            UserPrincipal owner = aclView.getOwner();
            AclEntry entry = AclEntry.newBuilder()
                    .setType(AclEntryType.ALLOW)
                    .setPrincipal(owner)
                    .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                    .build();
            aclView.setAcl(List.of(entry));
        }
    }
}
