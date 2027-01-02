package org.openveyra.flow;

import org.openveyra.agents.CommunityDiagnostics;
import org.openveyra.security.PrivateStateFile;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.util.*;

/**
 * OS-user-local scheduler for ONLY built-in read-only diagnostic API actions.
 * No bearer credentials, telemetry, model output, target URLs, or executable
 * handlers are persisted. The trusted caller reauthenticates every API call.
 */
public final class DiagnosticSchedule {
    private static final String HEADER = "OPENVEYRA-DIAGNOSTIC-SCHEDULE-V1";
    private static final int MAX_PLANS = 32;
    public enum Trigger { NEVER, ATTENTION, INSUFFICIENT_DATA, ANY_FINDING, ALWAYS }
    public enum Outcome { NEVER_RUN, RUNNING, COMPLETE, BRANCH_COMPLETE, FAILED }

    public record Plan(String name, UUID instanceId, List<String> primary,
                       CommunityDiagnostics.Mode mode, Trigger trigger, List<String> followUp,
                       int intervalMinutes, boolean paused, long nextDueMs, long lastRunMs, Outcome outcome) {
        public Plan {
            if (name == null || !name.matches("[a-zA-Z0-9_-]{1,40}") || instanceId == null
                    || mode == null || trigger == null || outcome == null
                    || intervalMinutes < 1 || intervalMinutes > 1440 || nextDueMs < 1 || lastRunMs < 0)
                throw new IllegalArgumentException("Invalid schedule");
            primary = validatedAgents(primary);
            followUp = List.copyOf(followUp);
            if (trigger == Trigger.NEVER) {
                if (!followUp.isEmpty()) throw new IllegalArgumentException("Unexpected branch");
            } else followUp = validatedAgents(followUp);
            if (lastRunMs == 0 && outcome != Outcome.NEVER_RUN || lastRunMs > 0 && outcome == Outcome.NEVER_RUN)
                throw new IllegalArgumentException("Invalid run state");
        }
        Plan withState(boolean isPaused, long due, long last, Outcome result) {
            return new Plan(name, instanceId, primary, mode, trigger, followUp, intervalMinutes, isPaused, due, last, result);
        }
    }
    public record Batch(List<CommunityDiagnostics.Status> statuses) {
        public Batch { statuses = List.copyOf(statuses); }
    }
    /** Trusted management adapter; do not construct from untrusted plan contents. */
    @FunctionalInterface public interface Runner {
        Batch run(UUID instance, List<String> ids, CommunityDiagnostics.Mode mode) throws IOException;
    }
    private final PrivateStateFile state;
    private final Clock clock;

    public DiagnosticSchedule(Path stateFile, Clock clock) {
        this.state = new PrivateStateFile(stateFile, 65_536);
        this.clock = Objects.requireNonNull(clock);
    }
    private static List<String> validatedAgents(List<String> ids) {
        if (ids == null || ids.isEmpty()) throw new IllegalArgumentException("Empty diagnostic plan");
        List<String> validated = CommunityDiagnostics.parsePlan(String.join(",", ids));
        if (!validated.equals(ids)) throw new IllegalArgumentException("Invalid diagnostic plan");
        return validated;
    }
    public List<Plan> list() throws IOException {
        return state.exclusive(session -> List.copyOf(read(session).values()));
    }
    public void create(String name, UUID instance, List<String> primary, CommunityDiagnostics.Mode mode,
                       Trigger trigger, List<String> followUp, int interval) throws IOException {
        create(name, instance, primary, mode, trigger, followUp, interval, false);
    }

    /** Never expose an imported plan to the watcher before its operator reviews it. */
    public void importPaused(String name, UUID instance, List<String> primary, CommunityDiagnostics.Mode mode,
                             Trigger trigger, List<String> followUp, int interval) throws IOException {
        create(name, instance, primary, mode, trigger, followUp, interval, true);
    }

    private void create(String name, UUID instance, List<String> primary, CommunityDiagnostics.Mode mode,
                        Trigger trigger, List<String> followUp, int interval, boolean paused) throws IOException {
        state.exclusive(session -> {
            var plans = read(session);
            if (plans.size() >= MAX_PLANS || plans.containsKey(name)) throw new IllegalArgumentException("Duplicate or excessive plans");
            plans.put(name, new Plan(name, instance, primary, mode, trigger, followUp, interval,
                    paused, now(), 0, Outcome.NEVER_RUN));
            write(session, plans);
            return null;
        });
    }
    /** Replace only configuration. Check the JVM binding and pause state under the watcher lock. */
    public void replacePaused(String name, UUID expectedInstance, List<String> primary,
                              CommunityDiagnostics.Mode mode, Trigger trigger, List<String> followUp,
                              int interval) throws IOException {
        editPaused(name, expectedInstance, old -> new Plan(name, old.instanceId(), primary, mode, trigger,
                followUp, interval, true, now(), 0, Outcome.NEVER_RUN));
    }

    /** Explicit operator action after a JVM restart. Never infer the new target from telemetry. */
    public void rebindPaused(String name, UUID expectedInstance, UUID replacement) throws IOException {
        if (replacement == null || replacement.equals(expectedInstance))
            throw new IllegalArgumentException("A different JVM instance is required");
        editPaused(name, expectedInstance, old -> new Plan(name, replacement, old.primary(), old.mode(),
                old.trigger(), old.followUp(), old.intervalMinutes(), true, now(), 0, Outcome.NEVER_RUN));
    }

    private void editPaused(String name, UUID expectedInstance, java.util.function.UnaryOperator<Plan> edit)
            throws IOException {
        state.exclusive(session -> {
            var plans = read(session);
            Plan old = required(plans, name);
            if (!old.paused() || !old.instanceId().equals(expectedInstance))
                throw new IllegalArgumentException("Expected paused schedule for this instance");
            plans.put(name, edit.apply(old));
            write(session, plans);
            return null;
        });
    }

    public void setPaused(String name, boolean paused) throws IOException {
        state.exclusive(session -> {
            var plans = read(session);
            Plan p = required(plans, name);
            if (p.paused() != paused) {
                plans.put(name, p.withState(paused, paused ? p.nextDueMs() : now(), p.lastRunMs(), p.outcome()));
                write(session, plans);
            }
            return null;
        });
    }
    public void remove(String name) throws IOException {
        state.exclusive(session -> {
            var plans = read(session);
            required(plans, name);
            plans.remove(name);
            write(session, plans);
            return null;
        });
    }

    /**
     * One due workflow, under a process-wide file lock. Persist RUNNING and
     * the next due instant before making any API request. A crash leaves
     * visible RUNNING (outcome unknown); missed intervals are never replayed.
     * Only read-only calls are possible, and there is no immediate retry.
     */
    public Optional<Plan> tick(Runner runner) throws IOException {
        Objects.requireNonNull(runner);
        return state.exclusive(session -> {
            var plans = read(session);
            long start = now();
            Plan p = plans.values().stream().filter(x -> !x.paused() && x.nextDueMs() <= start)
                    .min(Comparator.comparingLong(Plan::nextDueMs).thenComparing(Plan::name)).orElse(null);
            if (p == null) return Optional.empty();
            long due = Math.addExact(start, p.intervalMinutes() * 60_000L);
            Plan running = p.withState(false, due, start, Outcome.RUNNING);
            plans.put(p.name(), running);
            write(session, plans);
            Outcome outcome = Outcome.FAILED;
            try {
                Batch primary = runner.run(p.instanceId(), p.primary(), p.mode());
                verifyBatch(primary, p.primary());
                if (branch(p.trigger(), primary)) {
                    verifyBatch(runner.run(p.instanceId(), p.followUp(), p.mode()), p.followUp());
                    outcome = Outcome.BRANCH_COMPLETE;
                } else outcome = Outcome.COMPLETE;
            } catch (IOException | RuntimeException refused) {
                // Never retain URLs, provider messages, metric values or secrets.
                outcome = Outcome.FAILED;
            }
            Plan done = running.withState(false, due, start, outcome);
            plans.put(p.name(), done);
            write(session, plans);
            return Optional.of(done);
        });
    }

    private long now() {
        long now = clock.millis();
        if (now <= 0) throw new IllegalStateException("Invalid clock");
        return now;
    }
    private static void verifyBatch(Batch batch, List<String> expected) {
        if (batch == null || batch.statuses().size() != expected.size()) throw new SecurityException("Incomplete diagnosis");
    }
    private static boolean branch(Trigger trigger, Batch result) {
        boolean attention = result.statuses().contains(CommunityDiagnostics.Status.ATTENTION);
        boolean insufficient = result.statuses().contains(CommunityDiagnostics.Status.INSUFFICIENT_DATA);
        return switch (trigger) {
            case NEVER -> false;
            case ALWAYS -> true;
            case ATTENTION -> attention;
            case INSUFFICIENT_DATA -> insufficient;
            case ANY_FINDING -> attention || insufficient;
        };
    }
    private static Plan required(Map<String, Plan> plans, String name) {
        Plan p = plans.get(name);
        if (p == null) throw new IllegalArgumentException("Unknown schedule");
        return p;
    }

    private static TreeMap<String, Plan> read(PrivateStateFile.Session session) throws IOException {
        byte[] bytes = session.read();
        TreeMap<String, Plan> plans = new TreeMap<>();
        if (bytes == null) return plans;
        if (bytes.length == 0) throw new SecurityException("Empty schedule file");
        for (byte b : bytes) if (b < 0) throw new SecurityException("Invalid state encoding");
        String[] lines = new String(bytes, StandardCharsets.US_ASCII).split("\n", -1);
        if (lines.length < 2 || !HEADER.equals(lines[0]) || !lines[lines.length - 1].isEmpty()
                || lines.length > MAX_PLANS + 2) throw new SecurityException("Invalid schedule file");
        try {
            for (int i = 1; i < lines.length - 1; i++) {
                String[] f = lines[i].split("\t", -1);
                if (f.length != 11 || !(f[7].equals("true") || f[7].equals("false"))) throw new IllegalArgumentException();
                UUID id = UUID.fromString(f[1]);
                if (!id.toString().equals(f[1])) throw new IllegalArgumentException();
                Plan plan = new Plan(f[0], id, CommunityDiagnostics.parsePlan(f[2]), CommunityDiagnostics.Mode.valueOf(f[3]),
                        Trigger.valueOf(f[4]), f[5].isEmpty() ? List.of() : CommunityDiagnostics.parsePlan(f[5]),
                        Integer.parseInt(f[6]), Boolean.parseBoolean(f[7]), Long.parseLong(f[8]),
                        Long.parseLong(f[9]), Outcome.valueOf(f[10]));
                if (plans.putIfAbsent(plan.name(), plan) != null) throw new IllegalArgumentException();
            }
        } catch (RuntimeException malformed) { throw new SecurityException("Invalid schedule file"); }
        return plans;
    }
    private static void write(PrivateStateFile.Session session, Map<String, Plan> plans) throws IOException {
        StringBuilder out = new StringBuilder(HEADER).append('\n');
        for (Plan p : plans.values()) {
            out.append(String.join("\t", p.name(), p.instanceId().toString(), String.join(",", p.primary()),
                    p.mode().name(), p.trigger().name(), String.join(",", p.followUp()), Integer.toString(p.intervalMinutes()),
                    Boolean.toString(p.paused()), Long.toString(p.nextDueMs()), Long.toString(p.lastRunMs()), p.outcome().name())).append('\n');
        }
        session.write(out.toString().getBytes(StandardCharsets.US_ASCII));
    }
}
