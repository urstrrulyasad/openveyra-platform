package org.openveyra.shield;

import java.io.ObjectInputFilter;
import java.lang.instrument.Instrumentation;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * JVM Instrumentation entrypoint for OpenVeyra Shield ({@code -javaagent:openveyra-shield-core.jar=mode=protect}).
 * Installs a deterministic JEP 290 global {@link ObjectInputFilter}, configures {@link ShieldJdbcDriver},
 * and evaluates dynamic-attach policy. Zero LLM calls.
 *
 * Limitations: cannot intercept native JNI code or privileged OS administrators.
 */
public final class ShieldAgent {
    private static final AtomicReference<ShieldEngine> ACTIVE_ENGINE = new AtomicReference<>();
    private static final AtomicBoolean FILTER_INSTALLED = new AtomicBoolean(false);

    private ShieldAgent() {}

    public static void premain(String agentArgs, Instrumentation inst) {
        ShieldEngine engine = buildEngineFromArgs(agentArgs);
        activate(engine, false);
    }

    public static void agentmain(String agentArgs, Instrumentation inst) {
        ShieldEngine engine = buildEngineFromArgs(agentArgs);
        ShieldEngine.ShieldEvent attachCheck = engine.checkDiagnosticAttach();
        if (attachCheck.action() == ShieldEngine.Action.BLOCK) {
            System.err.println("[OpenVeyra Shield] Dynamic attach rejected by policy: " + attachCheck.reason());
            return;
        }
        activate(engine, true);
    }

    public static ShieldEngine activeEngine() {
        return ACTIVE_ENGINE.get();
    }

    /** Activates ShieldEngine, registers default JDBC guards, and installs global JEP 290 filter if unset. */
    public static boolean activate(ShieldEngine engine, boolean dynamicAttach) {
        ACTIVE_ENGINE.set(engine);
        ShieldJdbcDriver.configureDefaultGuards(new ShieldRuntimeGuards(engine));
        if (engine.policy().mode() == ShieldEngine.Mode.DISABLED) {
            return false;
        }
        return installGlobalFilterIfUnset(engine);
    }

    static boolean installGlobalFilterIfUnset(ShieldEngine engine) {
        if (FILTER_INSTALLED.get()) {
            return false;
        }
        ObjectInputFilter existing = ObjectInputFilter.Config.getSerialFilter();
        if (existing != null) {
            // Do not overwrite an application-configured global filter.
            return false;
        }
        ObjectInputFilter.Config.setSerialFilter(engine.deserializationFilter());
        FILTER_INSTALLED.set(true);
        return true;
    }

    static ShieldEngine buildEngineFromArgs(String agentArgs) {
        Map<String, String> parsed = parseArgs(agentArgs);
        ShieldEngine.Mode mode = ShieldEngine.Mode.valueOf(
                parsed.getOrDefault("mode", "PROTECT").trim().toUpperCase(Locale.ROOT)
        );
        Path fsRoot = Path.of(parsed.getOrDefault("fsRoot", "."));
        boolean allowAttach = Boolean.parseBoolean(parsed.getOrDefault("allowAttach", "false"));
        boolean allowHeapDump = Boolean.parseBoolean(parsed.getOrDefault("allowHeapDump", "false"));
        int rps = Integer.parseInt(parsed.getOrDefault("maxRps", "100"));
        ShieldEngine.ShieldPolicy policy = new ShieldEngine.ShieldPolicy(
                mode,
                Set.of("java.lang.", "java.util.", "java.time.", "java.math."),
                Set.of(),
                Set.of(),
                Set.of(),
                fsRoot,
                allowAttach,
                allowHeapDump,
                rps
        );
        return new ShieldEngine(policy);
    }

    private static Map<String, String> parseArgs(String raw) {
        Map<String, String> out = new HashMap<>();
        if (raw == null || raw.isBlank()) {
            return out;
        }
        for (String pair : raw.split(",")) {
            int idx = pair.indexOf('=');
            if (idx > 0 && idx < pair.length() - 1) {
                out.put(pair.substring(0, idx).trim(), pair.substring(idx + 1).trim());
            }
        }
        return out;
    }
}
