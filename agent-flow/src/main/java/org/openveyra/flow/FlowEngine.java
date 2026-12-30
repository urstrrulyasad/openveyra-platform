package org.openveyra.flow;

import org.openveyra.security.AuditLedger;
import org.openveyra.security.SentinelEngine;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

/**
 * Deterministic workflow orchestrator (OpenVeyra Flow).
 * Enforces: independent Sentinel authorization per step (no superuser orchestrator),
 * idempotency keys (duplicate prevention), retries, compensation/rollback on failure,
 * execution budgets, and parameter-bound approval verification.
 */
public final class FlowEngine {
    public record Approval(String approvalId, String stepId, String paramsDigest, Instant expiresAt, String approver) {}

    public record FlowStep(
            String stepId,
            SentinelEngine.Capability requiredCapability,
            String target,
            String paramsCanonical,
            boolean requiresApproval,
            int maxRetries,
            Supplier<String> action,
            Runnable compensation
    ) {}

    public record StepOutcome(String stepId, String status, String result, int attempts) {}

    public record FlowResult(String idempotencyKey, boolean succeeded, boolean deduplicated, List<StepOutcome> outcomes, List<String> compensatedSteps) {}

    private final SentinelEngine sentinel;
    private final AuditLedger audit;
    private final int maxStepsPerFlow;
    private final Set<String> completedIdempotencyKeys = ConcurrentHashMap.newKeySet();

    public FlowEngine(SentinelEngine sentinel, AuditLedger audit, int maxStepsPerFlow) {
        this.sentinel = sentinel;
        this.audit = audit;
        this.maxStepsPerFlow = maxStepsPerFlow;
    }

    public static String digestParams(String stepId, String target, String paramsCanonical) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            String canon = stepId + "|" + (target == null ? "" : target) + "|" + (paramsCanonical == null ? "" : paramsCanonical);
            return HexFormat.of().formatHex(md.digest(canon.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public FlowResult executeSequential(
            String idempotencyKey,
            SentinelEngine.ScopedToken orchestratorToken,
            List<FlowStep> steps,
            Map<String, Approval> approvals,
            Instant now) {
        if (steps.size() > maxStepsPerFlow) {
            throw new SecurityException("Workflow exceeds maximum allowed step budget");
        }
        if (completedIdempotencyKeys.contains(idempotencyKey)) {
            audit.append(now.toEpochMilli(), orchestratorToken.agentId(), "FLOW_DEDUP", "SKIP", idempotencyKey);
            return new FlowResult(idempotencyKey, true, true, List.of(), List.of());
        }

        List<StepOutcome> outcomes = new ArrayList<>();
        List<FlowStep> executedForRollback = new ArrayList<>();
        List<String> compensated = new ArrayList<>();

        for (int i = 0; i < steps.size(); i++) {
            FlowStep step = steps.get(i);
            // Independent Sentinel check per delegated step — no superuser orchestrator!
            SentinelEngine.ScopedToken stepToken = new SentinelEngine.ScopedToken(
                    orchestratorToken.tokenId() + "-s" + i,
                    orchestratorToken.agentId(),
                    orchestratorToken.capabilities(),
                    orchestratorToken.expiresAt(),
                    orchestratorToken.nonce() + "-s" + i,
                    1);
            SentinelEngine.Decision auth = sentinel.authorize(stepToken, step.requiredCapability(), step.target(), now);
            if (!auth.allowed()) {
                outcomes.add(new StepOutcome(step.stepId(), "DENIED", auth.reason(), 0));
                rollback(executedForRollback, compensated, now, orchestratorToken.agentId());
                return new FlowResult(idempotencyKey, false, false, outcomes, compensated);
            }

            if (step.requiresApproval()) {
                Approval approval = approvals == null ? null : approvals.get(step.stepId());
                String expectedDigest = digestParams(step.stepId(), step.target(), step.paramsCanonical());
                if (approval == null || !now.isBefore(approval.expiresAt())
                        || !expectedDigest.equalsIgnoreCase(approval.paramsDigest())) {
                    outcomes.add(new StepOutcome(step.stepId(), "APPROVAL_INVALID", "missing, expired, or parameter-mismatched approval", 0));
                    rollback(executedForRollback, compensated, now, orchestratorToken.agentId());
                    return new FlowResult(idempotencyKey, false, false, outcomes, compensated);
                }
            }

            int attempts = 0;
            boolean ok = false;
            String output = "";
            while (attempts <= step.maxRetries()) {
                attempts++;
                try {
                    output = step.action().get();
                    ok = true;
                    break;
                } catch (RuntimeException ex) {
                    output = ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage();
                }
            }
            if (!ok) {
                outcomes.add(new StepOutcome(step.stepId(), "FAILED", output, attempts));
                rollback(executedForRollback, compensated, now, orchestratorToken.agentId());
                return new FlowResult(idempotencyKey, false, false, outcomes, compensated);
            }
            outcomes.add(new StepOutcome(step.stepId(), "SUCCEEDED", output, attempts));
            executedForRollback.add(step);
        }

        completedIdempotencyKeys.add(idempotencyKey);
        return new FlowResult(idempotencyKey, true, false, outcomes, compensated);
    }

    private void rollback(List<FlowStep> executed, List<String> compensated, Instant now, String actor) {
        for (int i = executed.size() - 1; i >= 0; i--) {
            FlowStep step = executed.get(i);
            if (step.compensation() != null) {
                step.compensation().run();
                compensated.add(step.stepId());
                audit.append(now.toEpochMilli(), actor, "FLOW_COMPENSATE", "ROLLED_BACK", step.stepId());
            }
        }
    }
}
