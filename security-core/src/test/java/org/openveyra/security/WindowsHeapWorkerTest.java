package org.openveyra.security;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/** Synthetic process lifecycle only: no Windows API or executable is invoked. */
class WindowsHeapWorkerTest {
    private static final class Worker extends Process {
        boolean alive = true, timeout, failClose, refuseTermination;
        boolean killed, outputClosed, interruptWait, interruptCleanup;
        int code = 2051, terminationWaits;

        @Override public OutputStream getOutputStream() {
            return new ByteArrayOutputStream() {
                @Override public void close() throws IOException {
                    outputClosed = true;
                    if (failClose) throw new IOException("pipe refused");
                }
            };
        }
        @Override public InputStream getInputStream() { return InputStream.nullInputStream(); }
        @Override public InputStream getErrorStream() { return InputStream.nullInputStream(); }
        @Override public int waitFor() { throw new AssertionError("Unbounded wait"); }
        @Override public boolean waitFor(long value, TimeUnit unit) throws InterruptedException {
            if (killed) {
                terminationWaits++;
                assertTrue(unit.toNanos(value) <= TimeUnit.SECONDS.toNanos(5));
                if (interruptCleanup) {
                    interruptCleanup = false;
                    throw new InterruptedException("cleanup");
                }
                if (refuseTermination) return false;
                alive = false;
                return true;
            }
            assertEquals(25, unit.toSeconds(value));
            if (interruptWait) throw new InterruptedException("launcher");
            if (timeout) return false;
            alive = false;
            return true;
        }
        @Override public int exitValue() {
            if (alive) throw new IllegalThreadStateException();
            return code;
        }
        @Override public boolean isAlive() { return alive; }
        @Override public void destroy() { throw new AssertionError("Non-forced termination"); }
        @Override public Process destroyForcibly() { killed = true; return this; }
    }

    @Test void resultRequiresExitAndValidNumericProtocol() throws Exception {
        var worker = new Worker();
        assertEquals(51, WindowsHeapWorker.await(worker));
        assertTrue(worker.outputClosed);
        assertFalse(worker.alive);
        assertFalse(worker.killed);
        var invalid = new Worker();
        invalid.code = 2101;
        assertThrows(IOException.class, () -> WindowsHeapWorker.await(invalid));
        assertFalse(invalid.killed);
        assertFalse(invalid.alive);
    }

    @Test void timeoutAndPipeFailureAwaitConfirmedTermination() {
        for (boolean timeout : new boolean[]{true,false}) {
            var worker = new Worker();
            worker.timeout = timeout;
            worker.failClose = !timeout;
            assertThrows(IOException.class, () -> WindowsHeapWorker.await(worker));
            assertTrue(worker.killed);
            assertFalse(worker.alive);
            assertEquals(1, worker.terminationWaits);
        }
    }

    @Test void unconfirmedTerminationRetainsOriginalFailureAndNeverReturnsReport() {
        var worker = new Worker();
        worker.timeout = true;
        worker.refuseTermination = true;
        var error = assertThrows(IOException.class, () -> WindowsHeapWorker.await(worker));
        assertEquals("Heap worker deadline", error.getMessage());
        assertEquals(1,error.getSuppressed().length);
        assertEquals("Heap worker termination not confirmed",error.getSuppressed()[0].getMessage());
        assertTrue(worker.alive);
        assertTrue(worker.killed);
    }

    @Test void repeatedInterruptionCannotSkipCleanupAndRetainsInterruptFlag() {
        var worker = new Worker();
        worker.interruptWait = true;
        worker.interruptCleanup = true;
        try {
            var error = assertThrows(InterruptedException.class, () -> WindowsHeapWorker.await(worker));
            assertEquals("launcher", error.getMessage());
            assertTrue(Thread.currentThread().isInterrupted());
            assertTrue(worker.killed);
            assertFalse(worker.alive);
            assertEquals(2, worker.terminationWaits);
        } finally {
            Thread.interrupted();
        }
    }
}
