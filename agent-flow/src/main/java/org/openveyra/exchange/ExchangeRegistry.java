package org.openveyra.exchange;

import org.openveyra.security.SentinelEngine;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Signed extension/skill/rule marketplace registry (OpenVeyra Exchange).
 * Rejects unsigned, tampered, revoked, or forbidden-capability extensions.
 * Extensions never bypass Sentinel or widen permissions.
 */
public final class ExchangeRegistry {
    public record ExtensionPackage(
            String id,
            String version,
            String publisher,
            String catalog, // "community" or "enterprise-private"
            Set<String> declaredPermissions,
            String keyId,
            String signatureBase64,
            String artifactSha256
    ) {
        public ExtensionPackage {
            declaredPermissions = Set.copyOf(declaredPermissions);
            if (artifactSha256 != null && !artifactSha256.matches("[a-f0-9]{64}"))
                throw new IllegalArgumentException("Expected lowercase SHA-256");
        }

        public ExtensionPackage(String id, String version, String publisher, String catalog,
                                Set<String> permissions, String keyId, String signatureBase64) {
            this(id, version, publisher, catalog, permissions, keyId, signatureBase64, null);
        }

        public byte[] canonicalBytes() {
            String perms = declaredPermissions.stream().sorted().reduce((a, b) -> a + "," + b).orElse("");
            String metadata = lp(id) + lp(version) + lp(publisher) + lp(catalog) + lp(perms) + lp(keyId);
            if (artifactSha256 != null) metadata += lp("artifact-sha256-v1") + lp(artifactSha256);
            return metadata.getBytes(StandardCharsets.UTF_8);
        }

        private static String lp(String s) {
            String v = s == null ? "" : s;
            return v.length() + ":" + v + ";";
        }
    }

    private final PublicKey trustedPublisherKey;
    private final Set<String> revokedIds = new HashSet<>();
    private final Map<String, ExtensionPackage> installed = new LinkedHashMap<>();

    public ExchangeRegistry(PublicKey trustedPublisherKey) {
        this.trustedPublisherKey = trustedPublisherKey;
    }

    public synchronized void revoke(String extensionId) {
        revokedIds.add(extensionId);
        installed.remove(extensionId);
    }

    public synchronized void installSigned(ExtensionPackage pkg) {
        if (pkg == null || pkg.id() == null || !pkg.id().matches("[a-z0-9.-]{2,64}")) {
            throw new SecurityException("Invalid extension identifier");
        }
        if (revokedIds.contains(pkg.id())) {
            throw new SecurityException("Extension is revoked: " + pkg.id());
        }
        for (String perm : pkg.declaredPermissions()) {
            if (!perm.matches("[A-Z][A-Z0-9_]{0,63}") || SentinelEngine.FORBIDDEN_ACTIONS.contains(perm)
                    || ("community".equals(pkg.catalog())
                        && !Set.of("READ_TELEMETRY", "READ_SBOM", "PROPOSE_TUNING").contains(perm))) {
                throw new SecurityException("Extension requests forbidden capability: " + perm);
            }
        }
        try {
            byte[] sig = Base64.getDecoder().decode(pkg.signatureBase64());
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(trustedPublisherKey);
            verifier.update(pkg.canonicalBytes());
            if (!verifier.verify(sig)) {
                throw new SecurityException("Invalid Ed25519 extension signature");
            }
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new SecurityException("Extension signature verification failed", e);
        }
        installed.put(pkg.id(), pkg);
    }

    public synchronized List<ExtensionPackage> listInstalled() {
        return Collections.unmodifiableList(List.copyOf(installed.values()));
    }
}
