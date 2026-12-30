package org.openveyra.collector;

import org.junit.jupiter.api.Test;
import org.openveyra.shield.ShieldEngine;
import org.springframework.mock.env.MockEnvironment;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class CommunityCatalogTest {
    @Test
    void defaultCommunityStudioDoesNotRegisterUnlicensedEnterpriseAgents() {
        ShieldEngine shield = new ShieldEngine(ShieldEngine.ShieldPolicy.bankingDefault(Path.of(".")));
        PlatformController controller = new PlatformController(null, new MockEnvironment(),
                shield, new ShieldHttpFilter(shield));
        assertEquals("Community", controller.licenseStatus().get("edition"));
        assertEquals(false, controller.licenseStatus().get("enterpriseActive"));
        assertEquals(true, controller.licenseStatus().get("standardJvmAllowed"));
        assertEquals(true, controller.licenseStatus().get("essentialSecurityAllowed"));
        assertEquals(true, controller.licenseStatus().get("auditReadAllowed"));
        assertEquals(9, controller.agents().size());
        assertTrue(controller.agents().stream().allMatch(agent -> "Community".equals(agent.get("edition"))));
    }
}
