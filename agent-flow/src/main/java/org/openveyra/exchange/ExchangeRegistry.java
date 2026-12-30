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
            String signatureBase64
    ) {
        public byte[] canonicalBytes() {
            String perms = declaredPermissions.stream().sorted().reduce((a, b) -> a + "," + b).orElse("");
            return (lp(id) + lp(version) + lp(publisher) + lp(catalog) + lp(perms) + lp(keyId))
                    .getBytes(StandardCharsets.UTF_8);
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
            if (SentinelEngine.FORBIDDEN_ACTIONS.contains(perm.trim().toUpperCase())) {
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
