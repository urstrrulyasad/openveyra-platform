package org.openveyra.security;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** Package-private transport for the trusted local DPAPI helper; not an agent tool. */
final class DpapiHelperProcess {
    private DpapiHelperProcess() {}

    static byte[] exchange(List<String> command, byte[] input, Duration deadline, int maxOutput)
            throws IOException, InterruptedException, GeneralSecurityException {
        if (input.length == 0 || input.length > 16_384 || maxOutput < 1 || maxOutput > 16_384
                || deadline.isZero() || deadline.isNegative() || deadline.compareTo(Duration.ofSeconds(30)) > 0)
            throw new IllegalArgumentException("Invalid bounded DPAPI helper parameters");
        Process proc = new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.DISCARD).start();
        long expires = System.nanoTime() + deadline.toNanos();
        // Drain while writing: the bounded pipes may fill on either side.
        FutureTask<Void> writer = new FutureTask<>(() -> {
            try (var stdin = proc.getOutputStream()) { stdin.write(input); }
            return null;
        });
        FutureTask<byte[]> reader = new FutureTask<>(() -> {
            try (var stdout = proc.getInputStream()) {
                byte[] bytes = stdout.readNBytes(maxOutput + 1);
                if (bytes.length > maxOutput) {
                    Arrays.fill(bytes, (byte) 0);
                    proc.destroyForcibly();
                    throw new IOException("DPAPI response exceeded bound");
                }
                return bytes;
            }
        });
        Thread write = new Thread(writer, "openveyra-dpapi-input");
        Thread read = new Thread(reader, "openveyra-dpapi-output");
        write.setDaemon(true);
        read.setDaemon(true);
        try {
            write.start();
            read.start();
            if (!proc.waitFor(remaining(expires), TimeUnit.NANOSECONDS))
                throw new TimeoutException("DPAPI deadline");
            writer.get(remaining(expires), TimeUnit.NANOSECONDS);
            byte[] result = reader.get(remaining(expires), TimeUnit.NANOSECONDS);
            if (proc.exitValue() != 0 || result.length == 0) {
                Arrays.fill(result, (byte) 0);
                throw new GeneralSecurityException("Windows DPAPI helper failed");
            }
            return result;
        } catch (TimeoutException e) {
            throw new GeneralSecurityException("Windows DPAPI helper timed out");
        } catch (ExecutionException e) {
            throw new GeneralSecurityException("Windows DPAPI helper I/O refused");
        } finally {
            if (proc.isAlive()) proc.destroyForcibly();
            writer.cancel(true);
            reader.cancel(true);
            try { proc.getOutputStream().close(); } catch (IOException ignored) {}
            try { proc.getInputStream().close(); } catch (IOException ignored) {}
        }
    }

    private static long remaining(long deadline) throws TimeoutException {
        long nanos = deadline - System.nanoTime();
        if (nanos <= 0) throw new TimeoutException("DPAPI deadline");
        return nanos;
    }
}
