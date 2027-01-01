package org.openveyra.security;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * One bounded, advisory operation for trusted local management adapters only.
 * No caller-supplied command, worker path, environment, file or PID is accepted.
 * The Windows implementation does NOT enable generic AgentSandbox execution.
 */
public final class IsolatedHeapDiagnostic {
    public enum Pressure { NORMAL, ELEVATED, HIGH }
    public record Report(int percent, Pressure pressure) {}
    private final SentinelEngine sentinel;
    private final AuditLedger audit;

    public IsolatedHeapDiagnostic(SentinelEngine sentinel, AuditLedger audit) {
        this.sentinel = Objects.requireNonNull(sentinel);
        this.audit = Objects.requireNonNull(audit);
    }

    /** No privileged data read: callers submit two measurements from their own trusted telemetry. */
    public Report analyze(SentinelEngine.ScopedToken token, long used, long limit)
            throws IOException, InterruptedException {
        if (used < 0 || used > limit || limit < 1 || limit > 9_007_199_254_740_991L)
            throw new IllegalArgumentException("Invalid heap sample");
        if (!sentinel.authorize(token, SentinelEngine.Capability.READ_TELEMETRY, "isolated-heap",
                Instant.now()).allowed()) throw new SecurityException("Heap diagnostic not authorized");
        boolean success = false;
        try {
            String os = System.getProperty("os.name", "");
            int percent;
            if (os.startsWith("Windows")) percent = WindowsHeapWorker.run(used, limit);
            else if ("Linux".equals(os)) percent = linux(token.agentId(), used, limit);
            else throw new SecurityException("Isolated heap worker unavailable");
            Report report = validate(percent, used, limit);
            success = true;
            return report;
        } finally {
            audit.append(System.currentTimeMillis(), token.agentId(), "ISOLATED_HEAP",
                    success ? "COMPLETE" : "DENY", "read-only diagnostic");
        }
    }

    // Independently verify numeric results. Never consume text or instructions from a worker.
    static Report validate(int percent, long used, long limit) {
        if (percent < 0 || percent > 100 || percent != used * 100 / limit)
            throw new SecurityException("Invalid heap report");
        return new Report(percent, percent >= 90 ? Pressure.HIGH : percent >= 75 ? Pressure.ELEVATED : Pressure.NORMAL);
    }

    private int linux(String actor, long used, long limit) throws IOException, InterruptedException {
        var backend = AgentSandbox.detectVerifiedBackend();
        if (backend != AgentSandbox.IsolationBackend.LINUX_NAMESPACE_SECCOMP
                || !AgentSandbox.trustedExecutable(Path.of("/usr/bin/expr")))
            throw new SecurityException("Required installed isolation unavailable");
        Path root = Path.of("/var/lib/openveyra", AgentSandbox.installedHome().getFileName().toString(), "agent-workspaces");
        if (!root.equals(root.toRealPath()) || !Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)
                || !Files.getPosixFilePermissions(root).equals(PosixFilePermissions.fromString("rwx------")))
            throw new SecurityException("Private workspace unavailable");
        Path work = Files.createTempDirectory(root, "heap-",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        try {
            // No shell or interpreter. Shift by one because expr uses a nonzero exit for zero.
            var command = List.of("/usr/bin/expr", Long.toString(used), "*", "100", "/", Long.toString(limit), "+", "1");
            var result = new AgentSandbox(backend, audit).execute(actor, command, work, Duration.ofSeconds(5), 8);
            return decode(result);
        } finally {
            Files.delete(work);
        }
    }

    static int decode(AgentSandbox.SandboxResult result) {
        if (result.exitCode() != 0 || result.outputTruncated() || result.timedOut()
                || !result.stdout().matches("[1-9][0-9]{0,2}\n"))
            throw new SecurityException("Confined heap calculation failed");
        int percent = Integer.parseInt(result.stdout().strip()) - 1;
        if (percent > 100) throw new SecurityException("Heap result out of range");
        return percent;
    }
}
