package org.openveyra.flow;

import org.openveyra.security.AuditLedger;
import org.openveyra.security.GovernanceApproval;
import org.openveyra.security.OfflineLicenseVerifier;
import org.openveyra.security.SentinelEngine;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * Orchestrates only handlers registered by trusted Java management adapters.
 * Untrusted agents/models must never supply executable Supplier/Runnable objects.
 * Every attempt and compensation is independently charged to the parent token.
 */
public final class FlowEngine {
    /** Legacy unsigned proof; never authorizes a protected step. */
    @Deprecated
    public record Approval(String approvalId, String stepId, String paramsDigest, Instant expiresAt, String approver) {}
    public record FlowStep(String stepId, SentinelEngine.Capability requiredCapability,
                           String target, String paramsCanonical, boolean requiresApproval,
                           int maxRetries, Supplier<String> action, Runnable compensation) {}
    public record StepOutcome(String stepId, String status, String result, int attempts) {}
    public record FlowResult(String idempotencyKey, boolean succeeded, boolean deduplicated,
                             List<StepOutcome> outcomes, List<String> compensatedSteps) {
        public FlowResult {
            outcomes = List.copyOf(outcomes);
            compensatedSteps = List.copyOf(compensatedSteps);
        }
    }

    /** Created only by the trusted management adapter, never from model output. */
    public record ApprovalContext(GovernanceApproval gate, String authenticatedTenant,
                                  OfflineLicenseVerifier.License license, Instant lastObservedClock,
                                  Map<String, GovernanceApproval.Approval> approvals) {
        public ApprovalContext {
            Objects.requireNonNull(gate);
            if (!safe(authenticatedTenant)) throw new IllegalArgumentException("Invalid authenticated tenant");
            approvals = Map.copyOf(approvals);
        }
    }

    private record Admission(String planDigest, String state) {}
    private static final int MAX_IDEMPOTENCY = 10_000;
    private final SentinelEngine sentinel;
    private final AuditLedger audit;
    private final int maxStepsPerFlow;
    private final Map<String, Admission> admissions = new HashMap<>();

    public FlowEngine(SentinelEngine sentinel, AuditLedger audit, int maxStepsPerFlow) {
        this.sentinel = Objects.requireNonNull(sentinel);
        this.audit = Objects.requireNonNull(audit);
        if (maxStepsPerFlow <= 0 || maxStepsPerFlow > 100) throw new IllegalArgumentException("Invalid workflow step limit");
        this.maxStepsPerFlow = maxStepsPerFlow;
    }

    private static boolean safe(String s) { return s != null && s.matches("[A-Za-z0-9_.:-]{1,64}"); }
    private static byte[] canonical(String... fields) {
        try {
            var bytes = new ByteArrayOutputStream();
            try (var out = new DataOutputStream(bytes)) {
                for (String field : fields) {
                    if (field == null) out.writeInt(-1);
                    else {
                        byte[] value = field.getBytes(StandardCharsets.UTF_8);
                        out.writeInt(value.length); out.write(value);
                    }
                }
            }
            return bytes.toByteArray();
        } catch (IOException e) { throw new IllegalStateException(e); }
    }
    private static String sha(byte[] data) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data)); }
        catch (Exception e) { throw new IllegalStateException(e); }
    }
    public static String digestParams(String stepId, String target, String paramsCanonical) {
        return sha(canonical("OpenVeyra/FlowParams/v2", stepId,target,paramsCanonical));
    }

    /** The signed maker/checker request must commit to the flow and exact typed step parameters. */
    public static byte[] approvalParameters(String idempotencyKey, FlowStep step) {
        return canonical("OpenVeyra/FlowApproval/v1", idempotencyKey, step.stepId(),
            step.requiredCapability().name(), step.target(), step.paramsCanonical());
    }

    // Community path: unsigned or model-supplied Approval records confer no authority.
    public FlowResult executeSequential(String idempotencyKey, SentinelEngine.ScopedToken parent,
                                       List<FlowStep> steps, Map<String, Approval> ignored, Instant now) {
        return execute(idempotencyKey, parent, steps, null, now);
    }

    public FlowResult executeApprovedSequential(String idempotencyKey, SentinelEngine.ScopedToken parent,
                                               List<FlowStep> steps, ApprovalContext context, Instant now) {
        return execute(idempotencyKey, parent, steps, Objects.requireNonNull(context), now);
    }

    private FlowResult execute(String id, SentinelEngine.ScopedToken parent, List<FlowStep> input,
                               ApprovalContext governance, Instant now) {
        if (!safe(id) || parent == null || !safe(parent.agentId()) || now == null || input == null
                || input.isEmpty() || input.size() > maxStepsPerFlow) throw new SecurityException("Invalid workflow");
        List<FlowStep> steps = List.copyOf(input);
        var unique = new HashSet<String>();
        List<String> plan = new ArrayList<>();
        for (FlowStep step : steps) {
            if (step == null || !safe(step.stepId()) || !unique.add(step.stepId()) || step.requiredCapability() == null
                    || !safe(step.target()) || step.action() == null || step.maxRetries() < 0 || step.maxRetries() > 3
                    || (step.paramsCanonical() != null && step.paramsCanonical().getBytes(StandardCharsets.UTF_8).length > 4096)
                    || (step.requiresApproval() && (step.maxRetries() != 0 || step.compensation() != null)))
                throw new SecurityException("Invalid step or protected-step retry/compensation");
            plan.add(sha(canonical(step.stepId(),step.requiredCapability().name(),step.target(),step.paramsCanonical(),
                Boolean.toString(step.requiresApproval()),Integer.toString(step.maxRetries()),Boolean.toString(step.compensation()!=null))));
        }
        String admissionKey = sha(canonical(governance == null ? "community" : governance.authenticatedTenant(),
            parent.agentId(),id));
        String planDigest = sha(canonical(plan.toArray(String[]::new)));
        synchronized (admissions) {
            Admission prior = admissions.get(admissionKey);
            if (prior != null) {
                boolean same = prior.planDigest().equals(planDigest);
                boolean done = same && "SUCCEEDED".equals(prior.state());
                audit.append(now.toEpochMilli(), parent.agentId(), "FLOW_DEDUP", done ? "SKIP" : "DENY", "existing flow identity");
                return new FlowResult(id, done, true, List.of(), List.of());
            }
            if (admissions.size() >= MAX_IDEMPOTENCY) throw new SecurityException("Workflow admission capacity reached");
            admissions.put(admissionKey, new Admission(planDigest,"IN_PROGRESS"));
        }

        List<StepOutcome> outcomes = new ArrayList<>();
        List<FlowStep> executed = new ArrayList<>();
        List<String> compensated = new ArrayList<>();
        boolean success = false;
        long started = System.nanoTime();
        try {
            for (FlowStep step : steps) {
                boolean ok = false;
                int attempts = 0;
                for (int attempt=0; attempt<=step.maxRetries(); attempt++) {
                    Instant current = elapsedTime(now,started);
                    var auth = sentinel.authorizeStep(parent,step.requiredCapability(),step.target(),
                        operationId(id,step.stepId(),"execute",attempt),current);
                    if (!auth.allowed()) {
                        outcomes.add(new StepOutcome(step.stepId(),"DENIED",auth.reason(),attempts));
                        rollback(id,parent,executed,compensated,now,started);
                        return new FlowResult(id,false,false,outcomes,compensated);
                    }
                    if (step.requiresApproval() && !approved(governance,id,step)) {
                        outcomes.add(new StepOutcome(step.stepId(),"APPROVAL_INVALID","signed approval required",0));
                        rollback(id,parent,executed,compensated,now,started);
                        return new FlowResult(id,false,false,outcomes,compensated);
                    }
                    attempts++;
                    try {
                        // Don't return arbitrary action output, exception messages or application data.
                        step.action().get();
                        ok = true;
                        break;
                    } catch (RuntimeException e) { /* bounded, re-authorized retry */ }
                }
                if (!ok) {
                    outcomes.add(new StepOutcome(step.stepId(),"FAILED","registered action failed",attempts));
                    rollback(id,parent,executed,compensated,now,started);
                    return new FlowResult(id,false,false,outcomes,compensated);
                }
                outcomes.add(new StepOutcome(step.stepId(),"SUCCEEDED","registered action completed",attempts));
                executed.add(step);
            }
            success = true;
            return new FlowResult(id,true,false,outcomes,compensated);
        } finally {
            synchronized (admissions) { admissions.put(admissionKey,new Admission(planDigest,success ? "SUCCEEDED" : "FAILED")); }
        }
    }

    private boolean approved(ApprovalContext context,String flow,FlowStep step) {
        if (context == null) return false;
        GovernanceApproval.Action action = switch (step.requiredCapability()) {
            case RUN_JFR_CAPTURE -> GovernanceApproval.Action.REQUEST_DIAGNOSTICS;
            case PROPOSE_TUNING -> GovernanceApproval.Action.APPROVE_TUNING_PROPOSAL;
            default -> null;
        };
        if (action == null) return false;
        return context.gate().consume(context.authenticatedTenant(),action,step.target(),approvalParameters(flow,step),
            context.approvals().get(step.stepId()),context.license(),context.lastObservedClock()).allowed();
    }

    private void rollback(String id,SentinelEngine.ScopedToken parent,List<FlowStep> executed,
                          List<String> compensated,Instant now,long started) {
        for (int i=executed.size()-1;i>=0;i--) {
            FlowStep step=executed.get(i);
            if (step.compensation()==null) continue;
            Instant current=elapsedTime(now,started);
            var auth=sentinel.authorizeStep(parent,step.requiredCapability(),step.target(),
                operationId(id,step.stepId(),"compensate",0),current);
            if (!auth.allowed()) {
                audit.append(current.toEpochMilli(),parent.agentId(),"FLOW_COMPENSATE","DENY",step.stepId());
                continue;
            }
            try {
                step.compensation().run();
                compensated.add(step.stepId());
                audit.append(current.toEpochMilli(),parent.agentId(),"FLOW_COMPENSATE","ROLLED_BACK",step.stepId());
            } catch (RuntimeException e) {
                audit.append(current.toEpochMilli(),parent.agentId(),"FLOW_COMPENSATE","FAILED",step.stepId());
            }
        }
    }
    private static String operationId(String flow,String step,String phase,int attempt) {
        return sha(canonical("OpenVeyra/FlowOperation/v1",flow,step,phase,Integer.toString(attempt)));
    }
    private static Instant elapsedTime(Instant start,long nanoStart) {
        return start.plusNanos(Math.max(0L,System.nanoTime()-nanoStart));
    }
}
