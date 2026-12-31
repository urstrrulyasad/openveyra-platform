package org.openveyra.security;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

/**
 * Isolated execution only through the root-owned, packaged native boundary.
 * Environment variables and caller-supplied enum values cannot authorize raw execution.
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
        this.backend = Objects.requireNonNull(backend);
        this.audit = Objects.requireNonNull(audit);
    }

    private static Path installedHome() {
        String value = System.getProperty("openveyra.home", "");
        if (!value.matches("/opt/openveyra/jdk-(8|11|17|21|25)"))
            throw new SecurityException("Required installed sandbox path unavailable");
        return Path.of(value);
    }

    /** Trust only a root-owned physical executable and root-owned non-writable ancestors. */
    private static boolean trustedExecutable(Path executable) {
        try {
            if (!Files.isExecutable(executable) || !Files.isRegularFile(executable, LinkOption.NOFOLLOW_LINKS))
                return false;
            for (Path item = executable; item != null; item = item.getParent()) {
                if (Files.isSymbolicLink(item)) return false;
                Map<String,Object> attrs = Files.readAttributes(item, "unix:uid,mode", LinkOption.NOFOLLOW_LINKS);
                int uid = ((Number) attrs.get("uid")).intValue();
                int mode = ((Number) attrs.get("mode")).intValue();
                if (uid != 0 || (mode & 0022) != 0) return false;
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Availability is not a security proof: each invocation must still enter all
     * namespaces, mount the restricted root and install seccomp before executing.
     * Windows is deliberately disabled pending a real AppContainer boundary.
     */
    public static IsolationBackend detectVerifiedBackend() {
        if (!"Linux".equalsIgnoreCase(System.getProperty("os.name", ""))
                || !"amd64".equalsIgnoreCase(System.getProperty("os.arch", ""))) {
            return IsolationBackend.UNAVAILABLE;
        }
        try {
            Path home = installedHome();
            if (trustedExecutable(home.resolve("bin/openveyra-linux-isolate"))
                    && trustedExecutable(home.resolve("bin/openveyra-seccomp-filter"))
                    && trustedExecutable(Path.of("/usr/bin/bwrap"))
                    && trustedExecutable(Path.of("/usr/bin/prlimit")))
                return IsolationBackend.LINUX_NAMESPACE_SECCOMP;
        } catch (SecurityException ignored) {
            // Never interpret an environment flag as verification.
        }
        return IsolationBackend.UNAVAILABLE;
    }

    private static Path validateWorkspace(Path home, Path workspace) throws IOException {
        if (workspace == null) throw new SecurityException("Dedicated agent workspace required");
        String name = home.getFileName().toString();
        Path root = Path.of("/var/lib/openveyra", name, "agent-workspaces");
        if (!workspace.isAbsolute() || !root.equals(workspace.getParent())
                || !workspace.getFileName().toString().matches("[A-Za-z0-9_-]{1,100}")
                || !workspace.equals(workspace.toRealPath())
                || !Files.isDirectory(workspace, LinkOption.NOFOLLOW_LINKS))
            throw new SecurityException("Dedicated physical agent workspace required");
        Map<String,Object> base = Files.readAttributes(workspace, "unix:uid,mode", LinkOption.NOFOLLOW_LINKS);
        int uid = ((Number) base.get("uid")).intValue();
        int mode = ((Number) base.get("mode")).intValue();
        if (uid == 0 || (mode & 0777) != 0700)
            throw new SecurityException("Workspace must be private and non-root-owned");
        // Reject links, special files, foreign ownership and unbounded input trees.
        try (var paths = Files.walk(workspace)) {
            var it = paths.iterator();
            int count = 0;
            long bytes = 0;
            while (it.hasNext()) {
                Path p = it.next();
                if (++count > 1024 || Files.isSymbolicLink(p)
                        || !Files.getFileStore(p).equals(Files.getFileStore(workspace)))
                    throw new SecurityException("Invalid workspace contents");
                Map<String,Object> a = Files.readAttributes(p, "unix:uid,nlink,size,isDirectory,isRegularFile", LinkOption.NOFOLLOW_LINKS);
                if (((Number) a.get("uid")).intValue() != uid)
                    throw new SecurityException("Foreign workspace owner");
                if (Boolean.TRUE.equals(a.get("isRegularFile"))) {
                    if (((Number) a.get("nlink")).intValue() != 1)
                        throw new SecurityException("Linked files not permitted");
                    bytes += ((Number) a.get("size")).longValue();
                    if (bytes > 64L * 1024 * 1024) throw new SecurityException("Workspace byte budget exceeded");
                } else if (!Boolean.TRUE.equals(a.get("isDirectory"))) {
                    throw new SecurityException("Special file not permitted");
                }
            }
        }
        return workspace;
    }

    public SandboxResult execute(String agentId, List<String> command, Path workspaceDir,
                                 Duration timeout, int maxOutputBytes) throws IOException, InterruptedException {
        if (backend != IsolationBackend.LINUX_NAMESPACE_SECCOMP
                || detectVerifiedBackend() != IsolationBackend.LINUX_NAMESPACE_SECCOMP) {
            audit.append(System.currentTimeMillis(), agentId, "SANDBOX_EXEC", "DENY", "isolation unavailable (fail-closed)");
            throw new SecurityException("Untrusted agent execution disabled: required OS isolation unavailable");
        }
        if (command == null || command.isEmpty() || command.size() > 63 || timeout == null
                || timeout.isZero() || timeout.isNegative() || timeout.compareTo(Duration.ofSeconds(60)) > 0
                || maxOutputBytes <= 0 || maxOutputBytes > 1_048_576
                || command.stream().anyMatch(s -> s == null || s.indexOf('\0') >= 0 || s.length() > 8192))
            throw new IllegalArgumentException("Invalid sandbox execution parameters");
        Path home = installedHome();
        Path workspace = validateWorkspace(home, workspaceDir);
        String executable = command.get(0);
        if (!(executable.startsWith("/usr/bin/") || executable.startsWith("/bin/") || executable.startsWith("/workspace/")))
            throw new SecurityException("Executable outside sandbox namespace");

        List<String> wrapped = new ArrayList<>();
        wrapped.add(home.resolve("bin/openveyra-linux-isolate").toString());
        wrapped.add(workspace.toString());
        wrapped.addAll(command);
        ProcessBuilder pb = new ProcessBuilder(wrapped);
        pb.directory(workspace.toFile());
        pb.environment().clear();
        pb.redirectErrorStream(true);
        Process proc = pb.start();
        // Start draining immediately; otherwise a full stdout pipe deadlocks waitFor.
        OutputCapture capture = new OutputCapture(proc.getInputStream(), maxOutputBytes);
        Thread reader = new Thread(capture, "openveyra-sandbox-output");
        reader.setDaemon(true);
        try {
            proc.getOutputStream().close();
            reader.start();
            if (!proc.waitFor(Math.max(1, timeout.toMillis()), TimeUnit.MILLISECONDS)) {
                proc.destroyForcibly();
                proc.waitFor(5, TimeUnit.SECONDS);
                audit.append(System.currentTimeMillis(), agentId, "SANDBOX_EXEC", "TERMINATED", "timeout");
                return new SandboxResult(-1, "", true, false);
            }
            reader.join(2000);
            if (reader.isAlive() || capture.failed) {
                audit.append(System.currentTimeMillis(), agentId, "SANDBOX_EXEC", "DENY", "output capture incomplete");
                throw new SecurityException("Sandbox output capture failed");
            }
            int exit = proc.exitValue();
            // A nonzero exit never creates a successful authorization audit.
            audit.append(System.currentTimeMillis(), agentId, "SANDBOX_EXEC", exit == 0 ? "COMPLETE" : "FAILED", "exit=" + exit);
            return new SandboxResult(exit, capture.text(), false, capture.truncated);
        } finally {
            if (proc.isAlive()) proc.destroyForcibly();
            proc.getInputStream().close();
        }
    }

    private static final class OutputCapture implements Runnable {
        private final InputStream stream;
        private final int limit;
        private final ByteArrayOutputStream output = new ByteArrayOutputStream();
        private volatile boolean truncated;
        private volatile boolean failed;

        OutputCapture(InputStream stream, int limit) { this.stream = stream; this.limit = limit; }

        @Override public void run() {
            try (InputStream in = stream) {
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) != -1) {
                    int keep = Math.min(n, limit - output.size());
                    if (keep > 0) output.write(buf, 0, keep);
                    if (keep < n) truncated = true;
                }
            } catch (IOException e) {
                failed = true;
            }
        }

        String text() { return output.toString(StandardCharsets.UTF_8); }
    }
}
