package org.openveyra.collector;

import org.junit.jupiter.api.Test;
import org.openveyra.shield.ShieldEngine;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class ShieldRepeatedParameterTest {
    @Test void inspectsAllRepeatedValuesBeforeController() throws Exception {
        var filter = new ShieldHttpFilter(new ShieldEngine(ShieldEngine.ShieldPolicy.bankingDefault(Path.of("."))));
        var request = new MockHttpServletRequest("GET", "/api/v1/search");
        request.setParameter("q", "synthetic safe", "' OR 1=1 --");
        var response = new MockHttpServletResponse();
        var chain = new MockFilterChain();
        filter.doFilter(request, response, chain);
        assertEquals(403, response.getStatus());
        assertNull(chain.getRequest());
        assertEquals(1, filter.blockedCount());
        assertFalse(response.getContentAsString().contains("synthetic safe"));
        assertFalse(filter.recentBlocks().toString().contains("synthetic safe"));
    }
}
