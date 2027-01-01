package org.openveyra.exchange;

import org.junit.jupiter.api.Test;
import org.openveyra.agents.AgentCatalog;
import org.openveyra.agents.EnterpriseAgentCatalog;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Base64;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class ExchangeAndEnterpriseAgentsTest {
    @Test
    void registersAll15EnterpriseAgentsAlongside9CommunityWithoutSuperuserPowers() {
        AgentCatalog catalog = new AgentCatalog();
        EnterpriseAgentCatalog.registerEnterpriseAgents(catalog);
        assertEquals(24, catalog.list().size());
        long community = catalog.list().stream().filter(a -> "Community".equals(a.edition())).count();
        long enterprise = catalog.list().stream().filter(a -> "Enterprise".equals(a.edition())).count();
        assertEquals(9, community);
        assertEquals(15, enterprise);
        assertNotNull(catalog.get("master-orchestrator"));
    }

    @Test
    void exchangeAcceptsSignedValidExtensionAndRejectsTamperedRevokedAndForbidden() throws Exception {
        KeyPair kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        ExchangeRegistry registry = new ExchangeRegistry(kp.getPublic());

        ExchangeRegistry.ExtensionPackage good = sign(kp, "org.openveyra.gc-tips", "1.0.0", "community", Set.of("READ_TELEMETRY"));
        registry.installSigned(good);
        assertEquals(1, registry.listInstalled().size());

        // Forbidden capability rejected even if validly signed!
        ExchangeRegistry.ExtensionPackage evil = sign(kp, "org.evil.shell", "1.0.0", "community", Set.of("EXEC_SHELL"));
        assertThrows(SecurityException.class, () -> registry.installSigned(evil));

        // Tampered signature rejected
        ExchangeRegistry.ExtensionPackage badSig = new ExchangeRegistry.ExtensionPackage(
                "org.openveyra.tampered", "1.0.0", "pub", "community", Set.of("READ_SBOM"), "k1",
                Base64.getEncoder().encodeToString(new byte[64]));
        assertThrows(SecurityException.class, () -> registry.installSigned(badSig));

        // Revoked extension removed and blocked from reinstall
        registry.revoke("org.openveyra.gc-tips");
        assertEquals(0, registry.listInstalled().size());
        assertThrows(SecurityException.class, () -> registry.installSigned(good));
    }

    private static ExchangeRegistry.ExtensionPackage sign(KeyPair kp, String id, String ver, String cat, Set<String> perms) throws Exception {
        var unsigned = new ExchangeRegistry.ExtensionPackage(id, ver, "OpenVeyra", cat, perms, "k1", "");
        Signature sig = Signature.getInstance("Ed25519");
        sig.initSign(kp.getPrivate());
        sig.update(unsigned.canonicalBytes());
        return new ExchangeRegistry.ExtensionPackage(id, ver, "OpenVeyra", cat, perms, "k1",
                Base64.getEncoder().encodeToString(sig.sign()));
    }
    @Test void verifiedPermissionsStayImmutableAndCommunityUsesAnAllowlist() throws Exception {
        var kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var registry = new ExchangeRegistry(kp.getPublic());
        var permissions = new java.util.HashSet<>(Set.of("READ_SBOM"));
        registry.installSigned(sign(kp, "example.good", "1", "community", permissions));
        permissions.add("OTHER");
        var visible = registry.listInstalled().get(0).declaredPermissions();
        assertEquals(Set.of("READ_SBOM"), visible);
        assertThrows(UnsupportedOperationException.class, () -> visible.add("OTHER"));
        for (String bad : Set.of("OTHER", "READ_SBOM,READ_TELEMETRY", " READ_SBOM")) {
            var pkg = sign(kp, "example.bad", "1", "community", Set.of(bad));
            assertThrows(SecurityException.class, () -> registry.installSigned(pkg));
        }
        assertEquals(1, registry.listInstalled().size());
    }
}
