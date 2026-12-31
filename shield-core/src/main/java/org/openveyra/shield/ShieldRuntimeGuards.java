package org.openveyra.shield;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.net.InetAddress;
import java.net.URI;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

/**
 * Real synchronous runtime interception adapters wiring ShieldEngine BEFORE harmful side effects.
 * Zero LLM calls in the request/execution path.
 */
public final class ShieldRuntimeGuards {
    public record HttpRequestContext(String clientKey, String method, String path, Map<String, String> params, long epochSecond) {}
    public record GuardDecision<T>(ShieldEngine.ShieldEvent event, boolean executed, T value) {}

    private final ShieldEngine engine;

    public ShieldRuntimeGuards(ShieldEngine engine) {
        this.engine = engine;
    }

    /** Intercepts an HTTP request prior to invoking application business logic. */
    public <T> GuardDecision<T> guardHttpRequest(HttpRequestContext req, Supplier<T> businessLogic) {
        ShieldEngine.ShieldEvent rate = engine.checkRateLimit(req.clientKey(), req.epochSecond());
        if (rate.action() == ShieldEngine.Action.BLOCK) {
            return new GuardDecision<>(rate, false, null);
        }
        ShieldEngine.ShieldEvent pathEvent = engine.checkPathAccess(Path.of(req.path().startsWith("/") ? req.path().substring(1) : req.path()).resolveSibling(
                req.path().startsWith("/") ? "." + req.path() : req.path()));
        if (req.path().contains("..") && pathEvent.action() == ShieldEngine.Action.BLOCK) {
            return new GuardDecision<>(new ShieldEngine.ShieldEvent("PATH_TRAVERSAL", ShieldEngine.Action.BLOCK,
                    "path traversal blocked before business logic", System.currentTimeMillis()), false, null);
        }
        if (req.params() != null) {
            for (String v : req.params().values()) {
                ShieldEngine.ShieldEvent sqli = engine.checkSqlFragment(v);
                if (sqli.action() == ShieldEngine.Action.BLOCK) return new GuardDecision<>(sqli, false, null);
                ShieldEngine.ShieldEvent xss = engine.checkXssPayload(v);
                if (xss.action() == ShieldEngine.Action.BLOCK) return new GuardDecision<>(xss, false, null);
            }
        }
        return new GuardDecision<>(rate, true, businessLogic.get());
    }

    /** Contextual JDBC enforcement: prefers parameterized SQL; blocks tainted dynamic queries before execution. */
    public <T> GuardDecision<T> guardJdbcQuery(String sql, boolean parameterized, Supplier<T> executor) {
        // PreparedStatement is not proof that every part of the SQL came
        // from trusted code. Inspect the SQL template, not bound values.
        ShieldEngine.ShieldEvent sqli = engine.checkSqlFragment(sql);
        if (sqli.action() != ShieldEngine.Action.ALLOW) {
            if (sqli.action() == ShieldEngine.Action.BLOCK) {
                return new GuardDecision<>(sqli, false, null);
            }
            return new GuardDecision<>(sqli, true, executor.get());
        }
        if (!parameterized && engine.policy().mode() == ShieldEngine.Mode.PROTECT && sql != null && sql.contains("'")) {
            return new GuardDecision<>(new ShieldEngine.ShieldEvent("SQLI_CONTEXT", ShieldEngine.Action.BLOCK,
                    "unparameterized quoted SQL literal blocked; use PreparedStatement", System.currentTimeMillis()),
                    false, null);
        }
        return new GuardDecision<>(new ShieldEngine.ShieldEvent("JDBC", ShieldEngine.Action.ALLOW,
                parameterized ? "parameterized query" : "checked dynamic query", System.currentTimeMillis()),
                true, executor.get());
    }

    boolean protectMode() {
        return engine.policy().mode() == ShieldEngine.Mode.PROTECT;
    }

    /** Guards JNDI lookup prior to remote resolution. */
    public <T> GuardDecision<T> guardJndi(String name, Supplier<T> lookup) {
        ShieldEngine.ShieldEvent ev = engine.checkJndiLookup(name);
        if (ev.action() == ShieldEngine.Action.BLOCK) {
            return new GuardDecision<>(ev, false, null);
        }
        return new GuardDecision<>(ev, true, lookup.get());
    }

    /** Guards ProcessBuilder execution prior to spawning OS child processes. */
    public GuardDecision<Process> guardProcess(List<String> command) throws IOException {
        if (command == null || command.isEmpty()) {
            return new GuardDecision<>(engine.checkProcessExec(""), false, null);
        }
        ShieldEngine.ShieldEvent ev = engine.checkProcessExec(command.get(0));
        if (ev.action() == ShieldEngine.Action.BLOCK) {
            return new GuardDecision<>(ev, false, null);
        }
        return new GuardDecision<>(ev, true, new ProcessBuilder(command).start());
    }

    /** Guards outbound HTTP/socket URI against SSRF using resolved IP at connection time. */
    public <T> GuardDecision<T> guardOutbound(URI uri, InetAddress resolved, Supplier<T> connector) {
        ShieldEngine.ShieldEvent ev = engine.checkOutboundUri(uri, resolved);
        if (ev.action() == ShieldEngine.Action.BLOCK) {
            return new GuardDecision<>(ev, false, null);
        }
        return new GuardDecision<>(ev, true, connector.get());
    }

    /** Real JVM-level ObjectInputStream deserialization using JEP 290 ObjectInputFilter. */
    public Object deserializeSafely(byte[] serialized) throws IOException, ClassNotFoundException {
        ObjectInputFilter filter = engine.deserializationFilter();
        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(serialized))) {
            ois.setObjectInputFilter(filter);
            return ois.readObject();
        }
    }

    /** Helper for tests: serializes an object to bytes. */
    static byte[] serializeForTest(Object obj) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(out)) {
            oos.writeObject(obj);
        }
        return out.toByteArray();
    }
}

