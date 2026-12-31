package org.openveyra.agents;

import org.openveyra.security.SentinelEngine;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * OpenVeyra Agent SDK catalog. All 9 Community built-in agents are free and unlimited.
 * Zero agents hold shell execution, credential read, or banking transaction capabilities.
 */
public final class AgentCatalog {
    public record AgentDefinition(
            String id,
            String name,
            String version,
            String edition,
            Set<SentinelEngine.Capability> capabilities,
            String instructions
    ) {
        public AgentDefinition {
            if (id == null || !id.matches("[a-z0-9-]{2,64}")) {
                throw new IllegalArgumentException("Invalid agent ID");
            }
            capabilities = Set.copyOf(capabilities);
        }
    }

    private final Map<String, AgentDefinition> registry = new LinkedHashMap<>();

    public AgentCatalog() {
        registerBuiltIn("jvm-diagnostic", "JVM Diagnostic Agent", Set.of(SentinelEngine.Capability.READ_TELEMETRY, SentinelEngine.Capability.INVOKE_LOCAL_AI));
        registerBuiltIn("gc-analysis", "GC Analysis Agent", Set.of(SentinelEngine.Capability.READ_TELEMETRY, SentinelEngine.Capability.RUN_JFR_CAPTURE));
        registerBuiltIn("memory-analysis", "Memory Analysis Agent", Set.of(SentinelEngine.Capability.READ_TELEMETRY, SentinelEngine.Capability.RUN_JFR_CAPTURE));
        registerBuiltIn("thread-analysis", "Thread Analysis Agent", Set.of(SentinelEngine.Capability.READ_TELEMETRY, SentinelEngine.Capability.RUN_JFR_CAPTURE));
        registerBuiltIn("java-security", "Java Security Agent", Set.of(SentinelEngine.Capability.READ_SBOM, SentinelEngine.Capability.READ_TELEMETRY));
        registerBuiltIn("dependency-analysis", "Dependency Analysis Agent", Set.of(SentinelEngine.Capability.READ_SBOM));
        registerBuiltIn("java-migration", "Java Migration Agent", Set.of(SentinelEngine.Capability.READ_SBOM, SentinelEngine.Capability.INVOKE_LOCAL_AI));
        registerBuiltIn("spring-boot-diagnostic", "Spring Boot Diagnostic Agent", Set.of(SentinelEngine.Capability.READ_TELEMETRY, SentinelEngine.Capability.READ_SBOM));
        registerBuiltIn("database-diagnostic", "Database Diagnostic Agent", Set.of(SentinelEngine.Capability.READ_TELEMETRY));
    }

    private void registerBuiltIn(String id, String name, Set<SentinelEngine.Capability> caps) {
        registry.put(id, new AgentDefinition(id, name, "1.0.0", "Community", caps,
                "Read-only Java runtime diagnostic agent; zero shell or banking transaction authority."));
    }

    /** Registers a custom user agent without artificial Community Edition count caps. */
    public synchronized void registerCustom(AgentDefinition definition) {
        if (definition == null || registry.putIfAbsent(definition.id(), definition) != null) {
            throw new IllegalArgumentException("Agent identity already registered or invalid");
        }
    }

    public synchronized AgentDefinition get(String id) {
        return registry.get(id);
    }

    public synchronized List<AgentDefinition> list() {
        return Collections.unmodifiableList(List.copyOf(registry.values()));
    }
}
