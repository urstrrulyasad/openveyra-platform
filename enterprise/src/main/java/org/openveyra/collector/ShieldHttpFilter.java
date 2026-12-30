package org.openveyra.collector;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.openveyra.shield.ShieldEngine;
import org.openveyra.shield.ShieldRuntimeGuards;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Synchronous JVM-layer HTTP request guard backed by {@link ShieldRuntimeGuards}.
 * Blocks path traversal, SQLi/XSS query parameters, and per-client request floods
 * BEFORE Spring controllers execute. Zero LLM calls in the request path.
 */
final class ShieldHttpFilter extends OncePerRequestFilter {
    private final ShieldRuntimeGuards guards;
    private final AtomicLong inspectedCount = new AtomicLong();
    private final AtomicLong blockedCount = new AtomicLong();
    private final CopyOnWriteArrayList<ShieldEngine.ShieldEvent> recentBlocks = new CopyOnWriteArrayList<>();

    ShieldHttpFilter(ShieldEngine engine) {
        this.guards = new ShieldRuntimeGuards(engine);
    }

    long inspectedCount() {
        return inspectedCount.get();
    }

    long blockedCount() {
        return blockedCount.get();
    }

    List<ShieldEngine.ShieldEvent> recentBlocks() {
        return List.copyOf(recentBlocks);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        inspectedCount.incrementAndGet();
        Map<String, String> params = new LinkedHashMap<>();
        req.getParameterMap().forEach((k, v) -> {
            if (v != null && v.length > 0) {
                params.put(k, v[0]);
            }
        });
        String clientKey = req.getRemoteAddr() == null ? "unknown" : req.getRemoteAddr();
        ShieldRuntimeGuards.HttpRequestContext ctx = new ShieldRuntimeGuards.HttpRequestContext(
                clientKey,
                req.getMethod(),
                req.getRequestURI() == null ? "/" : req.getRequestURI(),
                params,
                System.currentTimeMillis() / 1000L
        );
        AtomicBoolean invoked = new AtomicBoolean(false);
        ShieldRuntimeGuards.GuardDecision<Void> decision = guards.guardHttpRequest(ctx, () -> {
            invoked.set(true);
            return null;
        });
        if (!decision.executed() || !invoked.get()) {
            blockedCount.incrementAndGet();
            if (recentBlocks.size() >= 100) {
                recentBlocks.remove(0);
            }
            recentBlocks.add(decision.event());
            int status = "RATE_LIMIT".equals(decision.event().control()) ? 429 : 403;
            res.setStatus(status);
            res.setContentType("application/json");
            res.getWriter().write("{\"error\":\"shield_blocked\",\"control\":\""
                    + decision.event().control() + "\"}");
            return;
        }
        chain.doFilter(req, res);
    }
}
