package org.openveyra.security;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.time.Duration;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/** Synthetic process handles only. No executable, OS isolation policy, or child process is invoked. */
class AgentSandboxMonitorTest {
    private static final class GeneratedOutput extends InputStream {
        final int length;
        int read;
        GeneratedOutput(int length) { this.length = length; }
        @Override public int read() { if (read >= length) return -1; read++; return 'x'; }
        @Override public int read(byte[] buffer, int offset, int count) {
            int n = Math.min(length-read,count);
            if (n == 0) return -1;
            Arrays.fill(buffer,offset,offset+n,(byte)'x'); read += n; return n;
        }
    }

    private static final class Worker extends Process {
        final InputStream output;
        volatile boolean alive, killed;
        boolean killWorks = true, interruptWait, deferredTermination, failStdinClose;
        int cleanupInterrupts, terminationWaits;
        Worker(InputStream output, boolean alive) { this.output = output; this.alive = alive; }
        @Override public OutputStream getOutputStream() {
            return new ByteArrayOutputStream() {
                @Override public void close() throws IOException {
                    if (failStdinClose) throw new IOException("fixture stdin close failed");
                }
            };
        }
        @Override public InputStream getInputStream() { return output; }
        @Override public InputStream getErrorStream() { return InputStream.nullInputStream(); }
        @Override public int waitFor() throws InterruptedException {
            while (alive) Thread.sleep(1);
            return exitValue();
        }
        @Override public boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException {
            if (killed) {
                terminationWaits++;
                assertTrue(unit.toNanos(timeout) <= TimeUnit.SECONDS.toNanos(5));
                if (cleanupInterrupts > 0) {
                    cleanupInterrupts--;
                    throw new InterruptedException("fixture repeated cancellation");
                }
                if (killWorks) alive = false;
                return !alive;
            }
            if (interruptWait) { interruptWait = false; throw new InterruptedException("fixture"); }
            if (alive) Thread.sleep(Math.min(5,unit.toMillis(timeout)));
            return !alive;
        }
        @Override public int exitValue() {
            if (alive) throw new IllegalThreadStateException();
            return killed ? 137 : 0;
        }
        @Override public boolean isAlive() { return alive; }
        @Override public void destroy() { destroyForcibly(); }
        @Override public Process destroyForcibly() { killed = true; if (killWorks && !deferredTermination) alive = false; return this; }
    }

    private static AuditLedger.Entry last(AuditLedger audit) {
        var entries = audit.snapshot();
        return entries.get(entries.size()-1);
    }

    @Test void retainsBoundedOutputAndSupportsExactDrainLimit() throws Exception {
        var output = new GeneratedOutput(AgentSandbox.MAX_DRAIN_BYTES);
        var audit = new AuditLedger();
        var process = new Worker(output,false);
        var result = AgentSandbox.monitor(process,Duration.ofSeconds(2),1024,audit,"fixture");
        assertEquals(0,result.exitCode());
        assertTrue(result.outputTruncated());
        assertEquals(1024,result.stdout().length());
        assertEquals(AgentSandbox.MAX_DRAIN_BYTES,output.read);
        assertFalse(process.killed);
        assertEquals("COMPLETE",last(audit).decision());
    }

    @Test void outputBudgetRefusesEvenIfProcessAlreadyExited() {
        for (boolean alive : new boolean[]{true,false}) {
            var output = new GeneratedOutput(AgentSandbox.MAX_DRAIN_BYTES + 8192);
            var worker = new Worker(output,alive);
            var audit = new AuditLedger();
            assertThrows(SecurityException.class,() -> AgentSandbox.monitor(worker,Duration.ofSeconds(2),16,audit,"fixture"));
            assertEquals(AgentSandbox.MAX_DRAIN_BYTES+1,output.read);
            assertFalse(worker.isAlive());
            assertEquals(alive,worker.killed);
            assertEquals("DENY",last(audit).decision());
            assertTrue(audit.snapshot().stream().noneMatch(e -> e.decision().equals("COMPLETE")));
        }
    }

    @Test void timeoutOnlyReportsTerminatedAfterConfirmedExit() throws Exception {
        var worker = new Worker(new ByteArrayInputStream(new byte[0]),true);
        var audit = new AuditLedger();
        var result = AgentSandbox.monitor(worker,Duration.ofMillis(20),32,audit,"fixture");
        assertTrue(result.timedOut());
        assertEquals("",result.stdout());
        assertTrue(worker.killed);
        assertFalse(worker.isAlive());
        assertEquals("TERMINATED",last(audit).decision());

        var unconfirmed = new Worker(InputStream.nullInputStream(),true);
        unconfirmed.killWorks = false;
        var denied = new AuditLedger();
        assertThrows(IOException.class,() -> AgentSandbox.monitor(unconfirmed,Duration.ofMillis(20),32,denied,"fixture"));
        assertTrue(unconfirmed.killed);
        assertTrue(unconfirmed.isAlive());
        assertEquals("DENY",last(denied).decision());
        assertTrue(denied.snapshot().stream().noneMatch(e -> e.decision().equals("TERMINATED")));
    }

    @Test void readerFailureCancelsWorkerWithoutReturningPartialOutput() {
        var failed = new InputStream() {
            @Override public int read() throws IOException { throw new IOException("synthetic private output"); }
        };
        var worker = new Worker(failed,true);
        var audit = new AuditLedger();
        assertThrows(SecurityException.class,() -> AgentSandbox.monitor(worker,Duration.ofSeconds(1),32,audit,"fixture"));
        assertTrue(worker.killed);
        assertFalse(worker.isAlive());
        assertEquals("DENY",last(audit).decision());
        assertFalse(last(audit).detail().contains("private output"));
    }

    @Test void interruptedMonitorCancelsWorkerAndNeverReturnsAdvisory() {
        var worker = new Worker(InputStream.nullInputStream(),true);
        worker.interruptWait = true;
        var audit = new AuditLedger();
        try {
            assertThrows(InterruptedException.class,() -> AgentSandbox.monitor(worker,Duration.ofSeconds(1),32,audit,"fixture"));
            assertTrue(Thread.currentThread().isInterrupted());
            assertTrue(worker.killed);
            assertFalse(worker.isAlive());
            assertEquals("DENY",last(audit).decision());
        } finally { Thread.interrupted(); }
    }

    @Test void repeatedCancellationDuringTerminationPreservesOriginalFailureAndStopsWorker() {
        var worker = new Worker(InputStream.nullInputStream(),true);
        worker.interruptWait = true;
        worker.deferredTermination = true;
        worker.cleanupInterrupts = 2;
        var audit = new AuditLedger();
        try {
            var error = assertThrows(InterruptedException.class,
                    () -> AgentSandbox.monitor(worker,Duration.ofSeconds(1),32,audit,"fixture"));
            assertEquals("fixture",error.getMessage());
            assertTrue(Thread.currentThread().isInterrupted());
            assertEquals(3,worker.terminationWaits);
            assertTrue(worker.killed);
            assertFalse(worker.isAlive());
            assertTrue(audit.snapshot().stream().allMatch(e -> e.decision().equals("DENY")));
        } finally { Thread.interrupted(); }
    }

    @Test void cancellationDuringTimeoutCleanupNeverReportsTerminatedOrPartialOutput() {
        var worker = new Worker(new ByteArrayInputStream(new byte[]{'x'}),true);
        worker.deferredTermination = true;
        worker.cleanupInterrupts = 1;
        var audit = new AuditLedger();
        try {
            assertThrows(InterruptedException.class,
                    () -> AgentSandbox.monitor(worker,Duration.ofMillis(20),32,audit,"fixture"));
            assertTrue(Thread.currentThread().isInterrupted());
            assertEquals(2,worker.terminationWaits);
            assertFalse(worker.isAlive());
            assertTrue(audit.snapshot().stream().allMatch(e -> e.decision().equals("DENY")));
        } finally { Thread.interrupted(); }
    }

    @Test void unconfirmedTerminationIsSuppressedOntoTheOriginalPipeFailure() {
        var worker = new Worker(InputStream.nullInputStream(),true);
        worker.failStdinClose = true;
        worker.killWorks = false;
        var audit = new AuditLedger();
        var primary = assertThrows(IOException.class,
                () -> AgentSandbox.monitor(worker,Duration.ofSeconds(1),32,audit,"fixture"));
        assertEquals("fixture stdin close failed",primary.getMessage());
        assertEquals(1,primary.getSuppressed().length);
        assertEquals("Sandbox termination not confirmed",primary.getSuppressed()[0].getMessage());
        assertEquals(1,worker.terminationWaits);
        assertTrue(worker.killed);
        assertTrue(worker.isAlive());
        assertTrue(audit.snapshot().stream().allMatch(e -> e.decision().equals("DENY")));
        assertTrue(audit.snapshot().stream().anyMatch(e -> e.detail().equals("worker cleanup not confirmed")));
    }

    @Test void interruptionWhileDrainingAnExitedWorkerRefusesResultAndWaitsForReader() throws Exception {
        var entered = new java.util.concurrent.CountDownLatch(1);
        var release = new java.util.concurrent.CountDownLatch(1);
        var finished = new java.util.concurrent.CountDownLatch(1);
        var restoredInterrupt = new java.util.concurrent.atomic.AtomicBoolean();
        var outcome = new java.util.concurrent.atomic.AtomicReference<Throwable>();
        var worker = new Worker(new InputStream() {
            @Override public int read() throws IOException {
                entered.countDown();
                try {
                    if (!release.await(5,TimeUnit.SECONDS)) throw new IOException("fixture release deadline");
                    return -1;
                } catch (InterruptedException e) { throw new IOException("fixture interrupted"); }
                finally { finished.countDown(); }
            }
        },false);
        var audit = new AuditLedger();
        Thread monitor = new Thread(() -> {
            try {
                AgentSandbox.monitor(worker,Duration.ofSeconds(1),32,audit,"fixture");
                outcome.set(new AssertionError("Unexpected result"));
            } catch (Throwable failure) {
                outcome.set(failure);
                restoredInterrupt.set(Thread.currentThread().isInterrupted());
            }
        },"synthetic-drain-monitor");
        monitor.setDaemon(true);
        monitor.start();
        try {
            assertTrue(entered.await(2,TimeUnit.SECONDS));
            monitor.interrupt();
            release.countDown();
            monitor.join(3000);
            assertFalse(monitor.isAlive());
            assertEquals(0,finished.getCount());
            assertInstanceOf(InterruptedException.class,outcome.get());
            assertTrue(restoredInterrupt.get());
            assertFalse(worker.killed);
            assertTrue(audit.snapshot().stream().allMatch(e -> e.decision().equals("DENY")));
        } finally { release.countDown(); monitor.interrupt(); monitor.join(3000); }
    }

    @Test void uncheckedReaderFailureIsNeverSuccessfulOutput() {
        var worker = new Worker(new InputStream() {
            @Override public int read() { throw new IllegalStateException("synthetic private output"); }
        },false);
        var audit = new AuditLedger();
        assertThrows(SecurityException.class,
                () -> AgentSandbox.monitor(worker,Duration.ofSeconds(1),32,audit,"fixture"));
        assertEquals("DENY",last(audit).decision());
        assertFalse(last(audit).detail().contains("private output"));
    }
}
