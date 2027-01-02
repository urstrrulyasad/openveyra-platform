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
        boolean killWorks = true, interruptWait;
        Worker(InputStream output, boolean alive) { this.output = output; this.alive = alive; }
        @Override public OutputStream getOutputStream() { return new ByteArrayOutputStream(); }
        @Override public InputStream getInputStream() { return output; }
        @Override public InputStream getErrorStream() { return InputStream.nullInputStream(); }
        @Override public int waitFor() throws InterruptedException {
            while (alive) Thread.sleep(1);
            return exitValue();
        }
        @Override public boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException {
            if (interruptWait) { interruptWait = false; throw new InterruptedException("fixture"); }
            if (alive && !killed) Thread.sleep(Math.min(5,unit.toMillis(timeout)));
            return !alive;
        }
        @Override public int exitValue() {
            if (alive) throw new IllegalThreadStateException();
            return killed ? 137 : 0;
        }
        @Override public boolean isAlive() { return alive; }
        @Override public void destroy() { destroyForcibly(); }
        @Override public Process destroyForcibly() { killed = true; if (killWorks) alive = false; return this; }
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
        assertThrows(InterruptedException.class,() -> AgentSandbox.monitor(worker,Duration.ofSeconds(1),32,audit,"fixture"));
        assertTrue(worker.killed);
        assertFalse(worker.isAlive());
        assertEquals("DENY",last(audit).decision());
    }
}
