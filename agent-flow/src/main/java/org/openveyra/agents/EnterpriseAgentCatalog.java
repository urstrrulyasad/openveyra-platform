package org.openveyra.agents;

import org.openveyra.security.SentinelEngine;

import java.util.Set;

/**
 * Registers the 15 approved Enterprise built-in agents alongside the 9 Community agents.
 * Master Orchestrator intentionally holds NO superuser, shell, or banking-transaction capability.
 */
public final class EnterpriseAgentCatalog {
    private EnterpriseAgentCatalog() {}

    public static void registerEnterpriseAgents(AgentCatalog catalog) {
        add(catalog, "master-orchestrator", "Master Orchestrator Agent",
                Set.of(SentinelEngine.Capability.READ_TELEMETRY, SentinelEngine.Capability.READ_SBOM));
        add(catalog, "autonomous-performance", "Autonomous Performance Agent",
                Set.of(SentinelEngine.Capability.READ_TELEMETRY, SentinelEngine.Capability.RUN_JFR_CAPTURE, SentinelEngine.Capability.PROPOSE_TUNING));
        add(catalog, "self-healing", "Self-Healing Agent",
                Set.of(SentinelEngine.Capability.READ_TELEMETRY, SentinelEngine.Capability.PROPOSE_TUNING));
        add(catalog, "threat-intelligence", "Threat Intelligence Agent",
                Set.of(SentinelEngine.Capability.READ_SBOM, SentinelEngine.Capability.READ_TELEMETRY));
        add(catalog, "incident-management", "Incident Management Agent",
                Set.of(SentinelEngine.Capability.READ_TELEMETRY, SentinelEngine.Capability.INVOKE_LOCAL_AI));
        add(catalog, "runtime-security", "Runtime Security Agent",
                Set.of(SentinelEngine.Capability.READ_TELEMETRY, SentinelEngine.Capability.READ_SBOM));
        add(catalog, "automated-code-remediation", "Automated Code Remediation Agent",
                Set.of(SentinelEngine.Capability.READ_SBOM, SentinelEngine.Capability.INVOKE_LOCAL_AI));
        add(catalog, "regression-testing", "Regression Testing Agent",
                Set.of(SentinelEngine.Capability.READ_TELEMETRY));
        add(catalog, "patch-management", "Patch Management Agent",
                Set.of(SentinelEngine.Capability.READ_SBOM));
        add(catalog, "compliance-agent", "Compliance Agent",
                Set.of(SentinelEngine.Capability.READ_SBOM, SentinelEngine.Capability.READ_TELEMETRY));
        add(catalog, "capacity-planning", "Capacity Planning Agent",
                Set.of(SentinelEngine.Capability.READ_TELEMETRY));
        add(catalog, "cost-optimization", "Cost Optimization Agent",
                Set.of(SentinelEngine.Capability.READ_TELEMETRY));
        add(catalog, "predictive-failure", "Predictive Failure Agent",
                Set.of(SentinelEngine.Capability.READ_TELEMETRY, SentinelEngine.Capability.RUN_JFR_CAPTURE));
        add(catalog, "enterprise-release-validation", "Enterprise Release Validation Agent",
                Set.of(SentinelEngine.Capability.READ_SBOM, SentinelEngine.Capability.READ_TELEMETRY));
        add(catalog, "runtime-recovery", "Runtime Recovery Agent",
                Set.of(SentinelEngine.Capability.READ_TELEMETRY));
    }

    private static void add(AgentCatalog catalog, String id, String name, Set<SentinelEngine.Capability> caps) {
        catalog.registerCustom(new AgentCatalog.AgentDefinition(
                id, name, "1.0.0", "Enterprise", caps,
                "Enterprise agent subject to Sentinel authorization, maker-checker approvals, and zero banking transaction access."));
    }
}
