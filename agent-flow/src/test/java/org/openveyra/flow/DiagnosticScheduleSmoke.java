package org.openveyra.flow;

import org.openveyra.agents.CommunityDiagnostics;
import org.openveyra.security.PrivateStateFile;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

public final class DiagnosticScheduleSmoke {
    static final class MutableClock extends Clock {
        long millis = 1_800_000_000_000L;
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { throw new UnsupportedOperationException(); }
        @Override public Instant instant() { return Instant.ofEpochMilli(millis); }
        @Override public long millis() { return millis; }
    }
    static void check(boolean condition, String message) { if (!condition) throw new AssertionError(message); }
    @FunctionalInterface interface Checked { void run() throws Exception; }
    static void refused(Class<? extends Throwable> expected, Checked code) throws Exception {
        try { code.run(); }
        catch (Throwable got) { if (expected.isInstance(got)) return; throw got; }
        throw new AssertionError("Expected refusal " + expected.getSimpleName());
    }
    static void exercise(Path root) throws Exception {
        Path file = root.resolve("state");
        MutableClock clock = new MutableClock();
        UUID id = UUID.randomUUID();
        DiagnosticSchedule s = new DiagnosticSchedule(file, clock);
        var primary = List.of("jvm-diagnostic");
        var followUp = List.of("gc-analysis", "memory-analysis");
        var mode = CommunityDiagnostics.Mode.PARALLEL;
        s.create("nightly", id, primary, mode, DiagnosticSchedule.Trigger.ATTENTION, followUp, 5);
        refused(IllegalArgumentException.class, () -> s.create("nightly", id, primary, mode, DiagnosticSchedule.Trigger.NEVER, List.of(), 1));
        refused(IllegalArgumentException.class, () -> s.create("bad", id, List.of("all"), mode, DiagnosticSchedule.Trigger.NEVER, List.of(), 1));
        refused(IllegalArgumentException.class, () -> s.create("bad", id, List.of("run-shell"), mode, DiagnosticSchedule.Trigger.NEVER, List.of(), 1));
        var reopened = new DiagnosticSchedule(file, clock);
        check(reopened.list().size() == 1, "Schedule did not persist");
        check(reopened.list().get(0).primary().equals(primary), "Plan changed");
        AtomicInteger calls = new AtomicInteger();
        var result = reopened.tick((instance, agents, execution) -> {
            check(instance.equals(id) && execution == mode, "Target/mode mismatch");
            int n = calls.incrementAndGet();
            check(agents.equals(n == 1 ? primary : followUp), "Incorrect branch");
            return new DiagnosticSchedule.Batch(n == 1 ? List.of(CommunityDiagnostics.Status.ATTENTION)
                    : List.of(CommunityDiagnostics.Status.OBSERVED, CommunityDiagnostics.Status.INSUFFICIENT_DATA));
        }).orElseThrow();
        check(result.outcome() == DiagnosticSchedule.Outcome.BRANCH_COMPLETE && calls.get() == 2, "Conditional branch not executed");
        check(reopened.tick((a,b,c) -> { throw new AssertionError("Duplicate run"); }).isEmpty(), "Duplicate invocation");
        reopened.setPaused("nightly", true);
        clock.millis += 600_000L;
        check(s.tick((a,b,c) -> { throw new AssertionError("Paused run"); }).isEmpty(), "Pause failed across restart");
        s.setPaused("nightly", false);
        var noBranch = reopened.tick((a,b,c) -> new DiagnosticSchedule.Batch(List.of(CommunityDiagnostics.Status.OBSERVED))).orElseThrow();
        check(noBranch.outcome() == DiagnosticSchedule.Outcome.COMPLETE, "Wrong non-branch state");
        clock.millis += 300_000L;
        var failure = s.tick((a,b,c) -> { throw new IOException("private test error"); }).orElseThrow();
        check(failure.outcome() == DiagnosticSchedule.Outcome.FAILED, "Failure not recorded");
        check(!Files.readString(file).contains("private test error"), "Leaked exception");
        clock.millis += 300_000L;
        CountDownLatch entered = new CountDownLatch(1), release = new CountDownLatch(1);
        var pool = Executors.newSingleThreadExecutor();
        try {
            var future = pool.submit(() -> s.tick((a,b,c) -> {
                entered.countDown();
                try { if (!release.await(5, TimeUnit.SECONDS)) throw new IOException("timeout"); }
                catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new IOException(e); }
                return new DiagnosticSchedule.Batch(List.of(CommunityDiagnostics.Status.OBSERVED));
            }));
            check(entered.await(5, TimeUnit.SECONDS), "Run not admitted");
            refused(PrivateStateFile.Busy.class, reopened::list);
            refused(PrivateStateFile.Busy.class, () -> reopened.rebindPaused("nightly", id, UUID.randomUUID()));
            check(Files.readString(file).contains("RUNNING"), "Pre-execution claim not persisted");
            release.countDown();
            check(future.get(5, TimeUnit.SECONDS).orElseThrow().outcome() == DiagnosticSchedule.Outcome.COMPLETE, "Concurrent run failed");
        } finally { release.countDown(); pool.shutdownNow(); }
        check(reopened.list().get(0).outcome() == DiagnosticSchedule.Outcome.COMPLETE, "Terminal state not persisted");
        if (Files.getFileStore(file).supportsFileAttributeView("posix")) {
            var original = Files.getPosixFilePermissions(file);
            check(original.equals(java.nio.file.attribute.PosixFilePermissions.fromString("rw-------")), "State permissions");
            Files.setPosixFilePermissions(file, java.nio.file.attribute.PosixFilePermissions.fromString("rw-r--r--"));
            refused(SecurityException.class, s::list);
            Files.setPosixFilePermissions(file, original);
        }
        reopened.remove("nightly");
        check(s.list().isEmpty(), "Removal not persisted");
        Files.writeString(file, "bad-state\n");
        refused(SecurityException.class, s::list);
        System.out.println("DIAGNOSTIC_SCHEDULE_SMOKE_PASS");
    }
    public static void main(String[] args) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("Temporary test directory required");
        exercise(Path.of(args[0]));
    }
}
