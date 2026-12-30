package org.openveyra.collector;

import org.junit.jupiter.api.Test;
import org.openveyra.shield.ShieldEngine;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class ShieldHttpFilterTest {
    @Test
    void blocksSqliXssPathTraversalAndAllowsNormalRequests() throws Exception {
        ShieldEngine engine = new ShieldEngine(ShieldEngine.ShieldPolicy.bankingDefault(Path.of(".")));
        ShieldHttpFilter filter = new ShieldHttpFilter(engine);

        MockHttpServletRequest okReq = new MockHttpServletRequest("GET", "/api/v1/platform/overview");
        MockHttpServletResponse okRes = new MockHttpServletResponse();
        MockFilterChain okChain = new MockFilterChain();
        filter.doFilter(okReq, okRes, okChain);
        assertEquals(200, okRes.getStatus());
        assertNotNull(okChain.getRequest());

        MockHttpServletRequest sqliReq = new MockHttpServletRequest("GET", "/api/v1/search");
        sqliReq.setParameter("q", "' OR 1=1 --");
        MockHttpServletResponse sqliRes = new MockHttpServletResponse();
        MockFilterChain sqliChain = new MockFilterChain();
        filter.doFilter(sqliReq, sqliRes, sqliChain);
        assertEquals(403, sqliRes.getStatus());
        assertNull(sqliChain.getRequest(), "Controller chain must NOT execute when Shield blocks SQLi");

        MockHttpServletRequest travReq = new MockHttpServletRequest("GET", "/files/../../etc/passwd");
        MockHttpServletResponse travRes = new MockHttpServletResponse();
        MockFilterChain travChain = new MockFilterChain();
        filter.doFilter(travReq, travRes, travChain);
        assertEquals(403, travRes.getStatus());
        assertNull(travChain.getRequest(), "Controller chain must NOT execute on path traversal");

        assertEquals(3, filter.inspectedCount());
        assertEquals(2, filter.blockedCount());
    }
}
