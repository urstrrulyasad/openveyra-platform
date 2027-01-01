package org.openveyra.collector;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.openveyra.exchange.ExchangeRegistry;
import org.springframework.core.env.Environment;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.UserPrincipal;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Read-only startup snapshot. No package loading, tool grants or runtime extension loading. */
final class ExchangeInventory {
    private static final String FILE = "OPENVEYRA_EXCHANGE_INVENTORY_FILE";
    private static final String KEY_ID = "OPENVEYRA_EXCHANGE_TRUSTED_KEY_ID";
    private static final String KEY = "OPENVEYRA_EXCHANGE_TRUSTED_KEY_DER_BASE64";
    private static final String REVOKED = "OPENVEYRA_EXCHANGE_REVOKED_IDS";
    private static final int MAX_BYTES = 128 * 1024;
    private static final int MAX_ARTIFACT = 4 * 1024 * 1024;
    private static final int MAX_TOTAL = 16 * 1024 * 1024;
    private static final int MAX_EXTENSIONS = 100;
    private static final String ID_PATTERN = "[a-z0-9.-]{2,64}";
    // Inventory is advisory only; do not accept arbitrary strings or operational capabilities.
    private static final Set<String> PERMISSIONS = Set.of("READ_TELEMETRY", "READ_SBOM", "PROPOSE_TUNING");
    private static final Set<String> FIELDS = Set.of(
            "id", "version", "publisher", "catalog", "declaredPermissions", "keyId", "signatureBase64");

    private static final ObjectMapper JSON = new ObjectMapper(JsonFactory.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(5).maxStringLength(1024).build())
            .build()).enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    private ExchangeInventory() {}

    static Map<String, Object> load(Environment env) {
        try {
            String file = env.getProperty(FILE);
            String keyId = env.getProperty(KEY_ID);
            String encodedKey = env.getProperty(KEY);
            String revocations = env.getProperty(REVOKED);
            if (file == null && keyId == null && encodedKey == null && revocations == null)
                return status("UNCONFIGURED", false, List.of(), 0);
            if (file == null || file.isBlank() || file.length() > 4096 || keyId == null
                    || !keyId.matches("[A-Za-z0-9._-]{1,64}") || encodedKey == null
                    || encodedKey.length() > 128 || revocations == null || revocations.length() > 6500)
                throw new SecurityException("Incomplete Exchange trust configuration");
            PublicKey key = KeyFactory.getInstance("Ed25519").generatePublic(
                    new X509EncodedKeySpec(Base64.getDecoder().decode(encodedKey)));
            Set<String> revoked = parseRevocations(revocations);
            ExchangeRegistry registry = new ExchangeRegistry(key);
            Path inventory = Path.of(file);
            JsonNode root = JSON.readTree(readPrivateFile(inventory, MAX_BYTES));
            if (root == null || !root.isArray() || root.size() > MAX_EXTENSIONS)
                throw new SecurityException("Invalid Exchange inventory");
            Set<String> ids = new HashSet<>();
            int revokedCount = 0;
            for (JsonNode entry : root) {
                ExchangeRegistry.ExtensionPackage pkg = parsePackage(entry, keyId);
                if (!ids.add(pkg.id())) throw new SecurityException("Duplicate extension");
                // Verify every entry (even one revoked by the operator). This
                // method-local registry is never exposed before removing revoked IDs.
                registry.installSigned(pkg);
                if (revoked.contains(pkg.id())) revokedCount++;
            }
            revoked.forEach(registry::revoke);
            // Only after verifying all signatures and removing revoked IDs may
            // the collector read opaque content-addressed siblings. Never load them.
            int remaining = MAX_TOTAL;
            for (var pkg : registry.listInstalled()) {
                if (pkg.artifactSha256() == null) continue;
                Path artifact = inventory.resolveSibling(pkg.artifactSha256() + ".bin");
                byte[] bytes = readPrivateFile(artifact, Math.min(remaining, MAX_ARTIFACT));
                if (bytes.length == 0 || !java.security.MessageDigest.isEqual(
                        java.security.MessageDigest.getInstance("SHA-256").digest(bytes),
                        java.util.HexFormat.of().parseHex(pkg.artifactSha256())))
                    throw new SecurityException("Artifact verification failed");
                remaining -= bytes.length;
            }
            List<Map<String, Object>> entries = registry.listInstalled().stream()
                    .map(pkg -> Map.<String, Object>of("id", pkg.id(), "version", pkg.version(),
                            "publisher", pkg.publisher(), "catalog", pkg.catalog(),
                            "declaredPermissions", pkg.declaredPermissions().stream().sorted().toList(),
                            "keyId", pkg.keyId(), "artifactVerified", pkg.artifactSha256() != null)).toList();
            return status("VERIFIED", true, entries, revokedCount);
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            // No local paths, signatures, raw keys or malformed input in response/log.
            return status("INVALID", true, List.of(), 0);
        }
    }

    private static Map<String, Object> status(String status, boolean configured,
                                               List<Map<String, Object>> entries, int revokedCount) {
        return Map.of("signedPackagesOnly", true, "sentinelEnforcementMandatory", true,
                "configured", configured, "inventoryStatus", status, "installedExtensions", entries,
                "revokedCount", revokedCount, "executionEnabled", false);
    }

    private static Set<String> parseRevocations(String value) {
        Set<String> revoked = new HashSet<>();
        if (!value.isEmpty()) {
            for (String id : value.split(",", -1)) {
                if (!id.matches(ID_PATTERN) || !revoked.add(id) || revoked.size() > MAX_EXTENSIONS)
                    throw new SecurityException("Invalid revocations");
            }
        }
        return Set.copyOf(revoked);
    }

    private static ExchangeRegistry.ExtensionPackage parsePackage(JsonNode entry, String trustedKeyId) {
        boolean bound = entry.has("artifactSha256");
        if (!entry.isObject() || entry.size() != FIELDS.size() + (bound ? 1 : 0))
            throw new SecurityException("Invalid package fields");
        for (String field : FIELDS) {
            if (!entry.has(field)) throw new SecurityException("Missing package field");
        }
        String id = field(entry, "id", ID_PATTERN);
        String version = field(entry, "version", "[A-Za-z0-9][A-Za-z0-9._+-]{0,63}");
        String publisher = field(entry, "publisher", "[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}");
        String catalog = field(entry, "catalog", "community");
        if (!field(entry, "keyId", "[A-Za-z0-9._-]{1,64}").equals(trustedKeyId))
            throw new SecurityException("Untrusted key ID");
        String signature = field(entry, "signatureBase64", "[A-Za-z0-9+/]{86}==");
        if (Base64.getDecoder().decode(signature).length != 64)
            throw new SecurityException("Invalid signature size");
        Set<String> permissions = new HashSet<>();
        JsonNode declared = entry.get("declaredPermissions");
        if (!declared.isArray() || declared.size() > PERMISSIONS.size())
            throw new SecurityException("Invalid permission list");
        for (JsonNode permission : declared) {
            if (!permission.isTextual() || !PERMISSIONS.contains(permission.textValue())
                    || !permissions.add(permission.textValue()))
                throw new SecurityException("Invalid declared permission");
        }
        return new ExchangeRegistry.ExtensionPackage(id, version, publisher, catalog,
                Set.copyOf(permissions), trustedKeyId, signature,
                bound ? field(entry, "artifactSha256", "[a-f0-9]{64}") : null);
    }

    private static String field(JsonNode entry, String field, String regex) {
        JsonNode value = entry.get(field);
        if (!value.isTextual() || !value.textValue().matches(regex))
            throw new SecurityException("Invalid package metadata");
        return value.textValue();
    }

    private static byte[] readPrivateFile(Path file, int limit) throws IOException {
        if (!file.isAbsolute() || !file.equals(file.normalize())
                || !file.equals(file.toRealPath()) || file.getParent() == null)
            throw new SecurityException("Invalid inventory path");
        Path parent = file.getParent();
        UserPrincipal service = file.getFileSystem().getUserPrincipalLookupService()
                .lookupPrincipalByName(System.getProperty("user.name"));
        validatePrivate(file, false, service);
        validatePrivate(parent, true, service);
        // Refuse untrusted owners and writable ancestors, even sticky shared directories.
        // The file and its containing directory must still be service-owner-only.
        for (Path dir = parent; dir != null; dir = dir.getParent()) {
            if (Files.isSymbolicLink(dir) || !Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS))
                throw new SecurityException("Unsafe inventory ancestor");
            var posix = Files.getFileAttributeView(dir, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            if (posix != null) {
                var attributes = posix.readAttributes();
                UserPrincipal root = dir.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName("root");
                if ((!attributes.owner().equals(service) && !attributes.owner().equals(root))
                        || attributes.permissions().contains(PosixFilePermission.GROUP_WRITE)
                        || attributes.permissions().contains(PosixFilePermission.OTHERS_WRITE))
                    throw new SecurityException("Writable inventory ancestor");
            } else {
                validateAclAncestor(dir, service);
            }
        }
        // Bounded read even if an operator accidentally replaces the file with a large one.
        try (var input = Files.newInputStream(file, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            byte[] data = input.readNBytes(limit + 1);
            if (data.length > limit) throw new SecurityException("Inventory too large");
            return data;
        }
    }

    private static void validateAclAncestor(Path dir, UserPrincipal service) throws IOException {
        var acl = Files.getFileAttributeView(dir, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (acl == null || acl.getAcl().isEmpty()) throw new SecurityException("Ancestor ACL unavailable");
        var lookup = dir.getFileSystem().getUserPrincipalLookupService();
        Set<UserPrincipal> trusted = new HashSet<>();
        trusted.add(service);
        trusted.add(lookup.lookupPrincipalByName("NT AUTHORITY\\SYSTEM"));
        trusted.add(lookup.lookupPrincipalByName("BUILTIN\\Administrators"));
        if (!trusted.contains(acl.getOwner())) throw new SecurityException("Untrusted inventory ancestor owner");
        Set<AclEntryPermission> replace = Set.of(AclEntryPermission.DELETE, AclEntryPermission.DELETE_CHILD,
                AclEntryPermission.WRITE_ACL, AclEntryPermission.WRITE_OWNER, AclEntryPermission.WRITE_ATTRIBUTES,
                AclEntryPermission.WRITE_NAMED_ATTRS, AclEntryPermission.WRITE_DATA);
        if (acl.getAcl().stream().anyMatch(e -> e.type() == AclEntryType.ALLOW && !trusted.contains(e.principal())
                && e.permissions().stream().anyMatch(replace::contains)))
            throw new SecurityException("Untrusted inventory ancestor ACL");
    }

    private static void validatePrivate(Path path, boolean directory, UserPrincipal service) throws IOException {
        if (directory ? !Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)
                : !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
            throw new SecurityException("Unexpected inventory file type");
        var posix = Files.getFileAttributeView(path, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (posix != null) {
            var attributes = posix.readAttributes();
            if (!attributes.owner().equals(service) || !attributes.permissions().contains(PosixFilePermission.OWNER_READ)
                    || (directory && !attributes.permissions().contains(PosixFilePermission.OWNER_EXECUTE))
                    || attributes.permissions().stream().anyMatch(p -> p.name().startsWith("GROUP_")
                            || p.name().startsWith("OTHERS_")))
                throw new SecurityException("Inventory must be service-owner-only");
            if (!directory && attributes.permissions().contains(PosixFilePermission.OWNER_EXECUTE))
                throw new SecurityException("Executable file refused");
            if (!directory && ((Number) Files.getAttribute(path, "unix:nlink",
                    LinkOption.NOFOLLOW_LINKS)).longValue() != 1)
                throw new SecurityException("Inventory must not be hard linked");
            return;
        }
        var acl = Files.getFileAttributeView(path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (acl == null || !acl.getOwner().equals(service) || acl.getAcl().isEmpty()
                || acl.getAcl().stream().anyMatch(e -> e.type() == AclEntryType.ALLOW && !e.principal().equals(service)))
            throw new SecurityException("Private inventory ACL unavailable");
    }
}
