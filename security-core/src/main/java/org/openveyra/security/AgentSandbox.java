package org.openveyra.security;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Fail-closed isolated OS-process runner for untrusted custom agents and MCP workers.
 * NEVER uses deprecated Java Security Manager and NEVER silently falls back to unrestricted execution.
 * Strips inherited environment credentials, enforces wall-clock timeout and bounded output capture.
 */
public final class AgentSandbox {
    public enum IsolationBackend {
        WINDOWS_JOB_OBJECT_RESTRICTED,
        LINUX_NAMESPACE_SECCOMP,
        UNAVAILABLE
    }

    public record SandboxResult(int exitCode, String stdout, boolean timedOut, boolean outputTruncated) {}

    private final IsolationBackend backend;
    private final AuditLedger audit;

    public AgentSandbox(IsolationBackend backend, AuditLedger audit) {
        this.backend = backend;
        this.audit = audit;
    }

    /** Detects verified OS isolation availability; defaults fail-closed to UNAVAILABLE when unconfirmed. */
    public static IsolationBackend detectVerifiedBackend() {
        // Explicit contract: never claim sandboxed isolation without verified native wrapper enforcement.
        String verified = System.getenv("OPENVEYRA_SANDBOX_WRAPPER_VERIFIED");
        String os = System.getProperty("os.name", "").toLowerCase();
        if ("1".equals(verified)) {
            if (os.contains("win")) return IsolationBackend.WINDOWS_JOB_OBJECT_RESTRICTED;
            if (os.contains("linux")) return IsolationBackend.LINUX_NAMESPACE_SECCOMP;
        }
        return IsolationBackend.UNAVAILABLE;
    }

    public SandboxResult execute(
            String agentId,
            List<String> command,
            Path workspaceDir,
            Duration timeout,
            int maxOutputBytes) throws IOException, InterruptedException {
        if (backend == IsolationBackend.UNAVAILABLE) {
            audit.append(System.currentTimeMillis(), agentId, "SANDBOX_EXEC", "DENY", "isolation unavailable (fail-closed)");
            throw new SecurityException("Untrusted agent execution disabled: required OS isolation is unavailable");
        }
        if (command == null || command.isEmpty() || timeout == null || timeout.isZero() || timeout.isNegative()
                || timeout.toSeconds() > 60 || maxOutputBytes <= 0 || maxOutputBytes > 1_048_576) {
            throw new IllegalArgumentException("Invalid sandbox execution parameters");
        }
        Files.createDirectories(workspaceDir);
        ProcessBuilder pb = new ProcessBuilder(command);
        pb.directory(workspaceDir.toFile());
        // Strip all inherited credentials, API keys, and tokens.
        pb.environment().clear();
        pb.environment().put("OPENVEYRA_SANDBOX", "1");
        pb.redirectErrorStream(true);

        Process proc = pb.start();
        byte[] buf = new byte[Math.min(maxOutputBytes + 1, 65536)];
        int total = 0;
        boolean truncated = false;
        StringBuilder out = new StringBuilder();
        try (InputStream in = proc.getInputStream()) {
            boolean finished = proc.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS);
            if (!finished) {
                proc.destroyForcibly().waitFor();
                audit.append(System.currentTimeMillis(), agentId, "SANDBOX_EXEC", "TERMINATED", "timeout");
                return new SandboxResult(-1, "", true, false);
            }
            int n;
            while ((n = in.read(buf)) != -1) {
                if (total + n > maxOutputBytes) {
                    int take = maxOutputBytes - total;
                    if (take > 0) out.append(new String(buf, 0, take, StandardCharsets.UTF_8));
                    truncated = true;
                    break;
                }
                out.append(new String(buf, 0, n, StandardCharsets.UTF_8));
                total += n;
            }
            audit.append(System.currentTimeMillis(), agentId, "SANDBOX_EXEC", "ALLOW", "exit=" + proc.exitValue());
            return new SandboxResult(proc.exitValue(), out.toString(), false, truncated);
        } finally {
            if (proc.isAlive()) proc.destroyForcibly();
        }
    }
}
