package org.openveyra.collector;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.openveyra.exchange.ExchangeRegistry;
import org.openveyra.shield.ShieldEngine;
import org.springframework.mock.env.MockEnvironment;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Base64;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class ExchangeInventoryTest {
    private static final ObjectMapper JSON = new ObjectMapper()
            .setSerializationInclusion(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL);
    private static final String ID = "org.example.gc";
    private static final String FILE = "OPENVEYRA_EXCHANGE_INVENTORY_FILE";
    private static final String KEY_ID = "OPENVEYRA_EXCHANGE_TRUSTED_KEY_ID";
    private static final String KEY = "OPENVEYRA_EXCHANGE_TRUSTED_KEY_DER_BASE64";
    private static final String REVOKED = "OPENVEYRA_EXCHANGE_REVOKED_IDS";
    private KeyPair pair;
    private Path directory, file;

    @BeforeEach void key() throws Exception {
        pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    }

    private void provision() throws Exception {
        // The implementation deliberately refuses shared writable ancestors (/tmp).
        Path target = Path.of("target").toRealPath();
        directory = Files.createTempDirectory(target, "exchange-", PosixFilePermissions.asFileAttribute(
                PosixFilePermissions.fromString("rwx------")));
        file = Files.createFile(directory.resolve("inventory.json"), PosixFilePermissions.asFileAttribute(
                PosixFilePermissions.fromString("rw-------")));
    }

    @AfterEach void cleanup() throws Exception {
        if (directory != null) {
            try (var paths = Files.list(directory)) {
                for (Path path : paths.toList()) Files.deleteIfExists(path);
            }
            Files.deleteIfExists(directory);
        }
    }

    private MockEnvironment config() {
        return new MockEnvironment().withProperty(FILE, file.toString()).withProperty(KEY_ID, "k1")
                .withProperty(KEY, Base64.getEncoder().encodeToString(pair.getPublic().getEncoded()))
                .withProperty(REVOKED, "");
    }

    private ExchangeRegistry.ExtensionPackage sign(String id, String version, String publisher, String catalog,
                                                     Set<String> perms, String keyId) throws Exception {
        var unsigned = new ExchangeRegistry.ExtensionPackage(id, version, publisher, catalog, perms, keyId, "");
        var signer = Signature.getInstance("Ed25519");
        signer.initSign(pair.getPrivate());
        signer.update(unsigned.canonicalBytes());
        return new ExchangeRegistry.ExtensionPackage(id, version, publisher, catalog, perms, keyId,
                Base64.getEncoder().encodeToString(signer.sign()));
    }

    private ExchangeRegistry.ExtensionPackage good() throws Exception {
        return sign(ID, "1.0.0", "Example Publisher", "community", Set.of("READ_TELEMETRY"), "k1");
    }

    private void write(Object... entries) throws Exception {
        Files.writeString(file, JSON.writeValueAsString(entries));
    }

    private PlatformController controller(MockEnvironment env) {
        ShieldEngine shield = new ShieldEngine(ShieldEngine.ShieldPolicy.bankingDefault(Path.of(".")));
        return new PlatformController(null, env, shield, new ShieldHttpFilter(shield));
    }

    private void invalid(MockEnvironment env) {
        var status = controller(env).exchangeStatus();
        assertEquals("INVALID", status.get("inventoryStatus"), status.toString());
        assertEquals(true, status.get("configured"));
        assertEquals(List.of(), status.get("installedExtensions"));
        assertEquals(false, status.get("executionEnabled"));
    }

    @Test void unconfiguredAndPartialAreDistinct() {
        var status = controller(new MockEnvironment()).exchangeStatus();
        assertEquals("UNCONFIGURED", status.get("inventoryStatus"));
        assertEquals(false, status.get("configured"));
        assertEquals(List.of(), status.get("installedExtensions"));
        invalid(new MockEnvironment().withProperty(REVOKED, ""));
    }

    @Test @EnabledOnOs(OS.LINUX)
    void verifiedSnapshotAndRevocationExcludeMetadataWithoutReturningSecrets() throws Exception {
        provision();
        var good = good();
        var second = sign("org.example.sbom", "2.0.1", "Example Publisher", "community", Set.of("READ_SBOM"), "k1");
        write(good, second);
        var env = config();
        var active = controller(env);
        var verified = active.exchangeStatus();
        assertEquals("VERIFIED", verified.get("inventoryStatus"));
        assertEquals(0, verified.get("revokedCount"));
        assertEquals(2, ((List<?>) verified.get("installedExtensions")).size());
        String output = JSON.writeValueAsString(verified);
        assertTrue(output.contains(ID));
        assertFalse(output.contains(good.signatureBase64()));
        assertFalse(output.contains(file.toString()));
        assertFalse(output.contains(env.getProperty(KEY)));
        env.setProperty(REVOKED, ID);
        var revoked = controller(env).exchangeStatus();
        assertEquals("VERIFIED", revoked.get("inventoryStatus"));
        assertEquals(1, revoked.get("revokedCount"));
        assertFalse(JSON.writeValueAsString(revoked).contains(ID));
        assertEquals(2, ((List<?>) active.exchangeStatus().get("installedExtensions")).size());
        write();
        assertEquals("VERIFIED", controller(env).exchangeStatus().get("inventoryStatus"));
        assertEquals(List.of(), controller(env).exchangeStatus().get("installedExtensions"));
    }

    @Test @EnabledOnOs(OS.LINUX)
    void invalidSignaturesCatalogPermissionsAndKeyFailEntireInventory() throws Exception {
        provision();
        var good = good();
        for (var rejected : List.of(
                new ExchangeRegistry.ExtensionPackage("org.example.changed", "1.0.0", "Example Publisher",
                        "community", Set.of("READ_TELEMETRY"), "k1", good.signatureBase64()),
                new ExchangeRegistry.ExtensionPackage("org.example.unsigned", "1.0.0", "Example",
                        "community", Set.of(), "k1", ""),
                sign("org.example.private", "1.0.0", "Example", "enterprise-private", Set.of(), "k1"),
                sign("org.example.forbidden", "1.0.0", "Example", "community", Set.of("EXEC_SHELL"), "k1"),
                sign("org.example.unknown", "1.0.0", "Example", "community", Set.of("READ_OTHER"), "k1"),
                sign("org.example.wrongkey", "1.0.0", "Example", "community", Set.of(), "k2"),
                good)) {
            write(good, rejected);
            invalid(config());
        }
        var tamperedRevoked = new ExchangeRegistry.ExtensionPackage(ID, "2.0.0", "Example Publisher",
                "community", Set.of("READ_TELEMETRY"), "k1", good.signatureBase64());
        write(tamperedRevoked);
        invalid(config().withProperty(REVOKED, ID));
        write(good);
        invalid(config().withProperty(KEY, Base64.getEncoder().encodeToString(
                KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPublic().getEncoded())));
        invalid(config().withProperty(REVOKED, "invalid list"));
    }

    @Test @EnabledOnOs(OS.LINUX)
    void malformedAndOversizedInventoryIsNotDisplayed() throws Exception {
        provision();
        String valid = JSON.writeValueAsString(good());
        for (String invalid : List.of("null", "{}", "[" + valid + "] []", "[" + valid.replace(
                "\"id\":\"", "\"id\":\"duplicate\",\"id\":\"") + "]",
                "[" + valid.replace("\"READ_TELEMETRY\"", "\"READ_TELEMETRY\",\"READ_TELEMETRY\"") + "]",
                "[" + valid.replace("\"id\":", "\"extra\":0,\"id\":") + "]", " ".repeat(131073))) {
            Files.writeString(file, invalid);
            invalid(config());
        }
        write(java.util.Collections.nCopies(101, good()).toArray());
        invalid(config());
        write(good());
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));
        invalid(config());
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwxrwx---"));
        invalid(config());
        Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"));
        var hardlink = Files.createLink(directory.resolve("copied.json"), file);
        invalid(config());
        Files.delete(hardlink);
        var symlink = Files.createSymbolicLink(directory.resolve("alias.json"), file);
        invalid(config().withProperty(FILE, symlink.toString()));
        assertEquals("VERIFIED", controller(config()).exchangeStatus().get("inventoryStatus"));
    }
    private ExchangeRegistry.ExtensionPackage bound(String digest) throws Exception {
        var pkg = new ExchangeRegistry.ExtensionPackage(ID, "1.2.3", "Example", "community",
                Set.of("READ_SBOM"), "k1", "", digest);
        var signer = Signature.getInstance("Ed25519");
        signer.initSign(pair.getPrivate());
        signer.update(pkg.canonicalBytes());
        return new ExchangeRegistry.ExtensionPackage(pkg.id(), pkg.version(), pkg.publisher(), pkg.catalog(),
                pkg.declaredPermissions(), pkg.keyId(), Base64.getEncoder().encodeToString(signer.sign()), digest);
    }

    @Test @EnabledOnOs(OS.LINUX)
    void requiresMatchingPrivateBytesAndDoesNotReadRevokedArtifacts() throws Exception {
        provision();
        byte[] opaque = {3,1,4,1,5};
        String hash = java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(opaque));
        var record = bound(hash);
        write(record);
        invalid(config());
        var revoked = controller(config().withProperty(REVOKED, ID)).exchangeStatus();
        assertEquals("VERIFIED", revoked.get("inventoryStatus"));
        assertEquals(1, revoked.get("revokedCount"));
        Path artifact = directory.resolve(hash + ".bin");
        Files.createFile(artifact, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        Files.write(artifact, opaque);
        var verified = controller(config()).exchangeStatus();
        assertEquals("VERIFIED", verified.get("inventoryStatus"));
        var first = (java.util.Map<?,?>)((List<?>)verified.get("installedExtensions")).get(0);
        assertEquals(true, first.get("artifactVerified"));
        assertFalse(JSON.writeValueAsString(verified).contains(hash));
        Files.write(artifact, new byte[]{5,4,3,2,1});
        invalid(config());
        Files.write(artifact, opaque);
        Files.setPosixFilePermissions(artifact, PosixFilePermissions.fromString("rwx------"));
        invalid(config());
        Files.setPosixFilePermissions(artifact, PosixFilePermissions.fromString("rw-------"));
        Files.createLink(directory.resolve("other"), artifact);
        invalid(config());
        Files.delete(artifact);
        Files.createSymbolicLink(artifact, directory.resolve("other"));
        invalid(config());
    }

    @Test @EnabledOnOs(OS.LINUX)
    void refusesStrippedDigestOrOversizedMatchingFile() throws Exception {
        provision();
        byte[] oversized = new byte[4 * 1024 * 1024 + 1];
        String hash = java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(oversized));
        var pkg = bound(hash);
        write(new ExchangeRegistry.ExtensionPackage(pkg.id(), pkg.version(), pkg.publisher(), pkg.catalog(),
                pkg.declaredPermissions(), pkg.keyId(), pkg.signatureBase64()));
        invalid(config());
        write(pkg);
        Path artifact = directory.resolve(hash + ".bin");
        Files.createFile(artifact, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        Files.write(artifact, oversized);
        invalid(config());
        write(good());
        var record = (java.util.Map<?,?>)((List<?>)controller(config()).exchangeStatus().get("installedExtensions")).get(0);
        assertEquals(false, record.get("artifactVerified"));
    }
}
