package org.openveyra.agents;

import org.openveyra.flow.FlowEngine;
import org.openveyra.security.AuditLedger;
import org.openveyra.security.SentinelEngine;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

/**
 * Built-in, deterministic Community agents. The trusted collector supplies at most
 * two authenticated, retained samples. User plans contain only allowlisted agent
 * IDs; they never supply Java code, file paths, prompts, tokens or tool callbacks.
 */
public final class CommunityDiagnostics {
    private static final List<String> IDS = List.of("jvm-diagnostic", "gc-analysis", "memory-analysis",
            "thread-analysis", "spring-boot-diagnostic", "database-diagnostic");

    public record Sample(long receivedAtEpochMs, Map<String, Long> metrics) {
        public Sample {
            if (receivedAtEpochMs <= 0 || metrics == null || metrics.size() > 128)
                throw new IllegalArgumentException("Invalid telemetry sample");
            metrics = Map.copyOf(metrics);
        }
        long value(String key) { return metrics.getOrDefault(key, -1L); }
    }

    public enum Status { OBSERVED, ATTENTION, INSUFFICIENT_DATA }
    public enum Mode { SEQUENTIAL, PARALLEL }
    // Only immutable sample DTOs and built-in deterministic actions enter this
    // fixed-size shared pool. Never admit user-supplied executable handlers.
    private static final ThreadPoolExecutor PARALLEL = new ThreadPoolExecutor(4, 4, 0L, TimeUnit.MILLISECONDS,
            new ArrayBlockingQueue<>(24), runnable -> {
                Thread thread = new Thread(runnable, "openveyra-readonly-diagnostic");
                thread.setDaemon(true);
                return thread;
            }, new ThreadPoolExecutor.AbortPolicy());
    public record Report(String agentId, Status status, Map<String, Number> metrics, List<String> recommendations) {
        public Report {
            metrics = Collections.unmodifiableMap(new LinkedHashMap<>(metrics));
            recommendations = List.copyOf(recommendations);
        }
    }
    public record Result(String instanceId, String source, boolean advisoryOnly, boolean succeeded,
                         boolean auditIntegrityOk, String mode, List<Report> reports, List<FlowEngine.StepOutcome> steps) {
        public Result {
            reports = List.copyOf(reports);
            steps = List.copyOf(steps);
        }
    }

    private CommunityDiagnostics() {}
    public static List<String> supportedAgents() { return IDS; }

    /** Reject duplicates, unknown IDs and oversized plans before touching tenant data. */
    public static List<String> parsePlan(String encoded) {
        if (encoded == null || encoded.isBlank() || encoded.length() > 160)
            throw new IllegalArgumentException("Invalid diagnostic plan");
        if ("all".equals(encoded)) return IDS;
        List<String> ids = List.of(encoded.split(",", -1));
        if (ids.size() > IDS.size() || !IDS.containsAll(ids)
                || new LinkedHashSet<>(ids).size() != ids.size())
            throw new IllegalArgumentException("Invalid diagnostic plan");
        return ids;
    }

    /**
     * Request-scoped Sentinel/Flow state is bounded and never exposed to the
     * caller; the collector records the tenant read in its persistent audit.
     * Only the global kill-switch predicate is supplied from platform policy.
     */
    public static Result run(List<String> plan, String instanceId, Supplier<List<Sample>> source,
                             boolean bankingMode, BooleanSupplier stopped) {
        return run(plan, instanceId, source, bankingMode, stopped, Mode.SEQUENTIAL);
    }

    public static Mode parseMode(String mode) {
        return switch (mode == null ? "" : mode) {
            case "sequential" -> Mode.SEQUENTIAL;
            case "parallel" -> Mode.PARALLEL;
            default -> throw new IllegalArgumentException("Invalid diagnostic mode");
        };
    }

    public static Result run(List<String> plan, String instanceId, Supplier<List<Sample>> source,
                             boolean bankingMode, BooleanSupplier stopped, Mode mode) {
        Objects.requireNonNull(mode);
        Objects.requireNonNull(source);
        Objects.requireNonNull(stopped);
        if (plan == null || plan.isEmpty() || plan.size() > IDS.size()
                || !IDS.containsAll(plan) || new LinkedHashSet<>(plan).size() != plan.size())
            throw new IllegalArgumentException("Invalid diagnostic plan");
        plan = List.copyOf(plan);
        if (instanceId == null || !UUID.fromString(instanceId).toString().equals(instanceId))
            throw new IllegalArgumentException("Invalid instance ID");
        if (stopped.getAsBoolean()) throw new SecurityException("Agent execution stopped");
        AuditLedger ledger = new AuditLedger();
        SentinelEngine sentinel = new SentinelEngine(ledger, bankingMode);
        String invocation = UUID.randomUUID().toString();
        Instant started = Instant.now();
        var token = new SentinelEngine.ScopedToken(invocation, "community-diagnostics",
                Set.of(SentinelEngine.Capability.READ_TELEMETRY), started.plusSeconds(30),
                UUID.randomUUID().toString(), plan.size() + 1);
        if (!sentinel.authorize(token, SentinelEngine.Capability.READ_TELEMETRY, instanceId, started).allowed()
                || stopped.getAsBoolean()) throw new SecurityException("Agent execution denied");
        List<Sample> samples = List.copyOf(source.get());
        if (samples.isEmpty()) throw new NoSuchElementException("No retained telemetry");
        if (samples.size() > 2) throw new IllegalArgumentException("Too many telemetry samples");
        Sample latest = samples.get(0);
        Sample previous = samples.size() == 2 ? samples.get(1) : null;
        if (previous != null && (latest.receivedAtEpochMs() < previous.receivedAtEpochMs()
                || latest.value("uptimeMs") <= previous.value("uptimeMs"))) previous = null;
        final Sample prior = previous;
        if (mode == Mode.PARALLEL)
            return parallel(plan, instanceId, invocation, token, sentinel, ledger, latest, prior, stopped);
        List<Report> reports = new ArrayList<>();
        List<FlowEngine.FlowStep> steps = new ArrayList<>();
        int i = 0;
        for (String agent : plan) {
            steps.add(new FlowEngine.FlowStep("step-" + (++i), SentinelEngine.Capability.READ_TELEMETRY,
                    instanceId, agent, false, 0, () -> {
                if (stopped.getAsBoolean()) throw new SecurityException("Agent execution stopped");
                reports.add(analyze(agent, latest, prior));
                return "advisory computed";
            }, null));
        }
        var result = new FlowEngine(sentinel, ledger, IDS.size()).executeSequential(
                invocation, token, steps, Map.of(), Instant.now());
        return new Result(instanceId, "tenant-telemetry", true, result.succeeded(),
                ledger.verifyIntegrity(), "sequential", reports, result.outcomes());
    }

    private record ParallelReport(Report report, FlowEngine.StepOutcome outcome, boolean succeeded) {}

    private static Result parallel(List<String> plan, String instanceId, String invocation,
            SentinelEngine.ScopedToken token, SentinelEngine sentinel, AuditLedger ledger,
            Sample latest, Sample previous, BooleanSupplier stopped) {
        List<Future<ParallelReport>> pending = new ArrayList<>();
        long start = System.nanoTime();
        try {
            for (int i = 0; i < plan.size(); i++) {
                String agent = plan.get(i), stepId = "step-" + (i + 1), flowId = invocation + "-" + i;
                pending.add(PARALLEL.submit(() -> {
                    // Capture authorization time inside Sentinel's monitor so
                    // concurrent workers cannot present reverse-ordered clocks.
                    SentinelEngine.Decision auth;
                    synchronized (sentinel) {
                        auth = sentinel.authorizeStep(token, SentinelEngine.Capability.READ_TELEMETRY,
                                instanceId, flowId, Instant.now());
                    }
                    if (!auth.allowed() || stopped.getAsBoolean())
                        return new ParallelReport(null, new FlowEngine.StepOutcome(stepId, "DENIED", "diagnostic denied", 0), false);
                    try {
                        // Only the hard-coded read-only analysis can run, never
                        // protected mutation, arbitrary handlers or compensation.
                        Report result = analyze(agent, latest, previous);
                        ledger.append(System.currentTimeMillis(), "community-diagnostics", "FLOW_PARALLEL_STEP", "COMPLETE", stepId);
                        return new ParallelReport(result, new FlowEngine.StepOutcome(stepId, "SUCCEEDED", "registered read-only action completed", 1), true);
                    } catch (RuntimeException e) {
                        ledger.append(System.currentTimeMillis(), "community-diagnostics", "FLOW_PARALLEL_STEP", "FAILED", stepId);
                        return new ParallelReport(null, new FlowEngine.StepOutcome(stepId, "FAILED", "registered read-only action failed", 1), false);
                    }
                }));
            }
            List<Report> reports = new ArrayList<>();
            List<FlowEngine.StepOutcome> outcomes = new ArrayList<>();
            boolean succeeded = true;
            // Collect in plan order despite concurrent execution, preserving the
            // exact report-to-step association and deterministic user presentation.
            for (Future<ParallelReport> future : pending) {
                long remaining = TimeUnit.SECONDS.toNanos(5) - (System.nanoTime() - start);
                if (remaining <= 0) throw new TimeoutException("Diagnostic deadline exceeded");
                var result = future.get(remaining, TimeUnit.NANOSECONDS);
                if (result.report() != null) reports.add(result.report());
                outcomes.add(result.outcome());
                succeeded &= result.succeeded();
            }
            return new Result(instanceId, "tenant-telemetry", true, succeeded && !stopped.getAsBoolean(),
                    ledger.verifyIntegrity(), "parallel", reports, outcomes);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new SecurityException("Diagnostic execution interrupted");
        } catch (RejectedExecutionException | ExecutionException | TimeoutException e) {
            throw new SecurityException("Bounded diagnostic execution unavailable");
        } finally {
            for (Future<?> future : pending) if (!future.isDone()) future.cancel(true);
            PARALLEL.purge();
        }
    }

    static Report analyze(String agent, Sample sample, Sample previous) {
        Map<String, Number> m = new LinkedHashMap<>();
        List<String> advice = new ArrayList<>();
        boolean attention = false, available = true;
        switch (agent) {
            case "jvm-diagnostic" -> {
                put(m, "uptimeMs", sample.value("uptimeMs"));
                put(m, "liveThreads", sample.value("liveThreads"));
                put(m, "heapUsedBytes", sample.value("heapUsedBytes"));
                double heap = heapPct(sample);
                if (heap >= 0) m.put("heapUsedPct", heap);
                attention = heap >= 85;
                available = !m.isEmpty();
                advice.add(attention ? "Inspect memory pressure with the memory and GC agents."
                        : "Current JVM counters are observations, not a health or availability guarantee.");
            }
            case "gc-analysis" -> {
                put(m, "gcCollections", sample.value("gcCollections"));
                put(m, "gcCollectionTimeMs", sample.value("gcCollectionTimeMs"));
                available = monotonic(sample, previous, "gcCollections", "gcCollectionTimeMs", "uptimeMs");
                if (available) {
                    long elapsed = sample.value("uptimeMs") - previous.value("uptimeMs");
                    long gc = sample.value("gcCollectionTimeMs") - previous.value("gcCollectionTimeMs");
                    long collections = sample.value("gcCollections") - previous.value("gcCollections");
                    m.put("intervalUptimeMs", elapsed);
                    m.put("intervalGcTimeMs", gc);
                    m.put("intervalCollections", collections);
                    double pct = (double) gc * 100.0 / elapsed;
                    m.put("aggregateGcTimePct", pct);
                    attention = pct >= 10;
                    advice.add(attention ? "Review GC logs or an authorized JFR capture before changing heap or collector flags."
                            : "No GC-time threshold crossed in this sample interval; aggregate time is not pause latency.");
                } else advice.add("Two samples with increasing uptime and monotonic GC counters are required.");
            }
            case "memory-analysis" -> {
                for (String k : List.of("heapUsedBytes", "heapCommittedBytes", "heapMaxBytes", "nonHeapUsedBytes",
                        "metaspaceUsedBytes", "directBufferUsedBytes")) put(m, k, sample.value(k));
                double heap = heapPct(sample);
                if (heap >= 0) m.put("heapUsedPct", heap);
                if (previous != null && sample.value("heapUsedBytes") >= 0 && previous.value("heapUsedBytes") >= 0)
                    m.put("heapUsedDeltaBytes", sample.value("heapUsedBytes") - previous.value("heapUsedBytes"));
                available = heap >= 0;
                attention = heap >= 85;
                advice.add(attention ? "Check repeated GC cycles and retained-object evidence before changing memory settings."
                        : available ? "Compare multiple GC cycles; two heap samples cannot establish a memory leak."
                        : "Heap maximum is unavailable; utilization cannot be calculated.");
            }
            case "thread-analysis" -> {
                long threads = sample.value("liveThreads");
                put(m, "liveThreads", threads);
                available = threads >= 0;
                if (available && previous != null && previous.value("liveThreads") >= 0) {
                    long old = previous.value("liveThreads"), delta = threads - old;
                    m.put("liveThreadDelta", delta);
                    attention = delta >= 20 && delta >= old * 0.5;
                }
                advice.add(attention ? "Investigate sustained thread growth with an authorized thread dump."
                        : "Thread counts alone do not prove a deadlock or blocked request.");
            }
            case "spring-boot-diagnostic", "database-diagnostic" -> {
                String prefix = agent.equals("spring-boot-diagnostic") ? "http" : "jdbc";
                long count = sample.value(prefix + "Count"), errors = sample.value(prefix + "Errors");
                long total = sample.value(prefix + "TotalMicros"), max = sample.value(prefix + "MaxMicros");
                available = count > 0 && errors >= 0 && errors <= count && total >= 0 && max >= 0;
                if (available) {
                    m.put("observedOperations", count);
                    m.put("observedErrors", errors);
                    m.put("meanDurationMs", (double) total / count / 1000.0);
                    m.put("maxDurationMs", (double) max / 1000.0);
                    double rate = (double) errors * 100.0 / count;
                    m.put("errorPct", rate);
                    attention = rate >= 5;
                    advice.add(attention ? "Review application-side operation failures before making configuration changes."
                            : "Lifetime aggregate counters do not identify routes, queries, causes or individual request latency.");
                }
                if (prefix.equals("jdbc") && hasHikari(sample)) {
                    for (String key : List.of("hikariPools", "hikariActive", "hikariIdle", "hikariWaiting"))
                        m.put(key, sample.value(key));
                    boolean waiting = sample.value("hikariWaiting") > 0;
                    attention |= waiting;
                    available = true;
                    advice.add(waiting ? "Threads were waiting for a connection. Compare repeated samples and acquisition durations before resizing pools."
                            : "No connection waiters in this sample; this does not establish JDBC latency or capacity.");
                }
                if (!available) advice.add("Enable the supported opt-in operation telemetry and collect observed operations first.");
            }
            default -> throw new IllegalArgumentException("Unknown telemetry agent");
        }
        return new Report(agent, !available ? Status.INSUFFICIENT_DATA : attention ? Status.ATTENTION : Status.OBSERVED,
                m, advice);
    }

    private static boolean hasHikari(Sample sample) {
        if (sample.value("schemaVersion") < 5 || sample.value("schemaVersion") > 8
                || sample.value("hikariPools") < 1 || sample.value("hikariPools") > 64) return false;
        for (String key : List.of("hikariActive", "hikariIdle", "hikariWaiting"))
            if (sample.value(key) < 0 || sample.value(key) > 1_000_000) return false;
        return true;
    }

    private static boolean monotonic(Sample s, Sample p, String... fields) {
        if (p == null || s.value("uptimeMs") <= p.value("uptimeMs")) return false;
        for (String f : fields) if (p.value(f) < 0 || s.value(f) < p.value(f)) return false;
        return true;
    }
    private static double heapPct(Sample s) {
        long max = s.value("heapMaxBytes"), used = s.value("heapUsedBytes");
        return max > 0 && used >= 0 ? (double) used * 100.0 / max : -1;
    }
    private static void put(Map<String, Number> m, String key, long value) {
        if (value >= 0) m.put(key, value);
    }
}
