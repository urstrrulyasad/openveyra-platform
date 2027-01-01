package org.openveyra.collector;

import org.openveyra.agents.AgentCatalog;
import org.openveyra.agents.CommunityDiagnostics;
import jakarta.servlet.http.HttpServletRequest;
import org.openveyra.ai.ProviderCatalog;
import org.openveyra.cli.JdkManager;
import org.openveyra.security.AuditLedger;
import org.openveyra.security.OfflineLicenseVerifier;
import org.openveyra.security.SentinelEngine;
import org.openveyra.shield.ShieldEngine;
import org.openveyra.shield.ShieldJdbcDriver;
import org.springframework.core.env.Environment;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.NoSuchElementException;

/**
 * Real read-only platform status APIs backing OpenVeyra Studio.
 * Protected by AccessFilter (requires read bearer token or openveyra.read OIDC scope).
 * Never exposes credentials, tokens, private keys, or mock telemetry.
 */
@RestController
@RequestMapping("/api/v1/platform")
class PlatformController {
    private final FleetStore fleet;
    private final JdkManager jdkManager;
    private final AgentCatalog agentCatalog;
    private final AuditLedger auditLedger;
    private final SentinelEngine sentinel;
    private final ShieldEngine shield;
    private final ShieldHttpFilter shieldHttpFilter;
    private final boolean bankingMode;
    private final TenantRateLimiter analysisLimiter = new TenantRateLimiter(2, 20, 64);

    PlatformController(FleetStore fleet, Environment env, ShieldEngine shield, ShieldHttpFilter shieldHttpFilter) {
        this.fleet = fleet;
        this.bankingMode = env.getProperty("OPENVEYRA_BANKING_MODE", Boolean.class, false);
        this.jdkManager = new JdkManager(Path.of(System.getProperty("user.home"), ".openveyra"));
        this.agentCatalog = new AgentCatalog();
        // No verified Enterprise entitlement is installed by this controller.
        // Keep the public runtime catalog in Community mode until secure entitlement wiring exists.
        this.auditLedger = new AuditLedger();
        this.sentinel = new SentinelEngine(this.auditLedger, this.bankingMode);
        this.shield = shield;
        this.shieldHttpFilter = shieldHttpFilter;
    }

    @GetMapping("/overview")
    Map<String, Object> overview() throws IOException {
        List<JdkManager.JdkInstallation> jdks = jdkManager.discover(JdkManager.defaultSearchRoots());
        return Map.of(
                "product", "OpenVeyra",
                "storageEngine", fleet.engineName(),
                "bankingMode", bankingMode,
                "discoveredJdks", jdks.size(),
                "registeredAgents", agentCatalog.list().size(),
                "approvedAiProviders", ProviderCatalog.all().size(),
                "sentinelKillSwitchActive", sentinel.isKillSwitchActive(),
                "sentinelAuditIntegrityOk", auditLedger.verifyIntegrity(),
                "shieldMode", shield.policy().mode().name()
        );
    }

    @GetMapping("/jdks")
    List<Map<String, Object>> jdks() throws IOException {
        return jdkManager.discover(JdkManager.defaultSearchRoots()).stream()
                .map(j -> Map.<String, Object>of(
                        "version", j.version(),
                        "major", j.major(),
                        "default", j.isDefault()))
                .toList();
    }

    @GetMapping("/agents")
    List<Map<String, Object>> agents() {
        return agentCatalog.list().stream()
                .map(a -> Map.<String, Object>of(
                        "id", a.id(),
                        "name", a.name(),
                        "version", a.version(),
                        "edition", a.edition(),
                        "execution", CommunityDiagnostics.supportedAgents().contains(a.id()) ? "telemetry" : "archive-required",
                        "capabilities", a.capabilities().stream().map(Enum::name).sorted().toList()))
                .toList();
    }

    // Read-only: the principal can inspect only its own retained JVM samples.
    // The only executable plan elements are six trusted deterministic handlers.
    @GetMapping({"/diagnostics/{instanceId}/{plan}", "/diagnostics/{instanceId}/{plan}/{mode}"})
    ResponseEntity<?> analyze(@PathVariable("instanceId") String instanceId, @PathVariable("plan") String plan,
                              @PathVariable(value="mode", required=false) String mode, HttpServletRequest request) {
        String tenant = (String) request.getAttribute("openveyra.tenant");
        if (tenant == null) return ResponseEntity.status(401).build();
        if (!analysisLimiter.permit(tenant)) return ResponseEntity.status(429).build();
        try {
            UUID id = UUID.fromString(instanceId);
            if (!id.toString().equals(instanceId)) throw new IllegalArgumentException("Invalid instance");
            List<String> agents = CommunityDiagnostics.parsePlan(plan);
            CommunityDiagnostics.Mode executionMode = CommunityDiagnostics.parseMode(mode == null ? "sequential" : mode);
            // Do not accept a user-supplied capability token, source, path or action.
            var result = CommunityDiagnostics.run(agents, instanceId,
                    () -> fleet.diagnosticSamples(tenant, id), bankingMode, sentinel::isKillSwitchActive, executionMode);
            return ResponseEntity.ok(result);
        } catch (NoSuchElementException e) {
            return ResponseEntity.status(404).body(Map.of("error", "No retained telemetry"));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of("error", "Invalid instance or diagnostic plan"));
        } catch (SecurityException e) {
            return ResponseEntity.status(403).body(Map.of("error", "Agent execution denied"));
        }
    }

    @GetMapping("/ai/providers")
    List<Map<String, Object>> aiProviders() {
        return ProviderCatalog.all().values().stream()
                .map(p -> Map.<String, Object>of(
                        "id", p.id(),
                        "localOnly", p.localOnly(),
                        "authScheme", p.authScheme().name(),
                        "format", p.format(),
                        "blockedByBankingMode", bankingMode && !p.localOnly(),
                        "supportsFixedEndpoint", ProviderCatalog.supportsFixedEndpoint(p.id()),
                        "configured", false,
                        "liveQualified", false))
                .toList();
    }

    @GetMapping("/sentinel")
    Map<String, Object> sentinelStatus() {
        return Map.of(
                "killSwitchActive", sentinel.isKillSwitchActive(),
                "bankingMode", bankingMode,
                "auditEntries", auditLedger.anchor().count(),
                "auditHeadHash", auditLedger.headHash(),
                "auditIntegrityOk", auditLedger.verifyIntegrity()
        );
    }

    @GetMapping("/shield")
    Map<String, Object> shieldStatus() {
        ShieldEngine.ShieldPolicy p = shield.policy();
        return Map.of(
                "mode", p.mode().name(),
                "allowDynamicAttach", p.allowDynamicAttach(),
                "allowHeapDump", p.allowHeapDump(),
                "maxRequestsPerSecondPerKey", p.maxRequestsPerSecondPerKey(),
                "syncLlmEnabled", false,
                "httpInspected", shieldHttpFilter.inspectedCount(),
                "httpBlocked", shieldHttpFilter.blockedCount(),
                "jdbcBlockedEvents", ShieldJdbcDriver.recentEvents().size()
        );
    }

    @GetMapping("/license")
    Map<String, Object> licenseStatus() {
        OfflineLicenseVerifier verifier = new OfflineLicenseVerifier(null, java.util.Set.of());
        OfflineLicenseVerifier.LicenseStatus status = verifier.evaluate(null, Instant.now(), null);
        return Map.of(
                "edition", status.enterpriseActive() ? "Enterprise" : "Community",
                "enterpriseActive", status.enterpriseActive(),
                "standardJvmAllowed", status.standardJvmAllowed(),
                "essentialSecurityAllowed", status.essentialSecurityAllowed(),
                "auditReadAllowed", status.auditReadAllowed(),
                "reason", status.reason()
        );
    }

    @GetMapping("/exchange")
    Map<String, Object> exchangeStatus() {
        return Map.of(
                "signedPackagesOnly", true,
                "sentinelEnforcementMandatory", true,
                "installedExtensions", List.of()
        );
    }
}
