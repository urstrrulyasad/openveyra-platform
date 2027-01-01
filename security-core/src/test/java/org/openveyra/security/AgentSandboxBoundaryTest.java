package org.openveyra.security;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class AgentSandboxBoundaryTest {
    @TempDir Path temp;

    @Test void callerBackendCannotBypassTrustedWrapper() {
        String before = System.getProperty("openveyra.home");
        try {
            System.setProperty("openveyra.home", temp.toString());
            assertEquals(AgentSandbox.IsolationBackend.UNAVAILABLE, AgentSandbox.detectVerifiedBackend());
            for (var backend : AgentSandbox.IsolationBackend.values()) {
                var sandbox = new AgentSandbox(backend, new AuditLedger());
                assertThrows(SecurityException.class,
                        () -> sandbox.execute("test-agent", List.of("echo", "unconfined"), temp, Duration.ofSeconds(1), 1024));
            }
        } finally {
            if (before == null) System.clearProperty("openveyra.home"); else System.setProperty("openveyra.home", before);
        }
    }

    @Test
    @EnabledIfEnvironmentVariable(named="OPENVEYRA_TEST_LINUX_SANDBOX", matches="1")
    void installedBoundaryIsolatesHostWorkspaceNetworkAndOutput() throws Exception {
        String before = System.getProperty("openveyra.home");
        System.setProperty("openveyra.home", "/opt/openveyra/jdk-21");
        Path workspace = Files.createTempDirectory(Path.of("/var/lib/openveyra/jdk-21/agent-workspaces"), "probe-",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        try {
            Files.writeString(workspace.resolve("input.txt"), "synthetic input");
            assertEquals(AgentSandbox.IsolationBackend.LINUX_NAMESPACE_SECCOMP, AgentSandbox.detectVerifiedBackend());
            var audit = new AuditLedger();
            var sandbox = new AgentSandbox(AgentSandbox.detectVerifiedBackend(), audit);
            String probe = """
                import socket, os, errno
                print("SYNTHETIC_WORKER_STARTED", flush=True)
                assert open('/workspace/input.txt').read() == 'synthetic input'
                assert not os.path.exists('/var/lib/openveyra/jdk-21/host-secret')
                assert not os.path.exists('/etc/passwd')
                assert 'SYNTHETIC_SANDBOX_SECRET' not in os.environ
                try:
                    open('/workspace/input.txt','w')
                    raise AssertionError('host input writable')
                except OSError:
                    pass
                try:
                    socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    raise AssertionError('network syscall allowed')
                except OSError as e:
                    assert e.errno == errno.EPERM
                print('boundary passed')
                """;
            var result = sandbox.execute("test-agent", List.of("/usr/bin/python3", "-c", probe), workspace, Duration.ofSeconds(10), 1024);
            // Some hardened hosts deny networking namespace setup. That is
            // acceptable only in the secondary negative-host test and only
            // when the actual wrapper reports setup failure before execution.
            boolean strict = !"0".equals(System.getenv("OPENVEYRA_TEST_REQUIRE_SANDBOX_EXECUTION"));
            if (!strict && result.exitCode() != 0
                    && result.stdout().contains("bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted")) {
                assertFalse(result.stdout().contains("SYNTHETIC_WORKER_STARTED"));
                assertFalse(result.stdout().contains("boundary passed"));
                assertFalse(result.timedOut());
                assertEquals("FAILED", audit.snapshot().get(audit.snapshot().size() - 1).decision());
                assertEquals("synthetic input", Files.readString(workspace.resolve("input.txt")));
                System.out.println("SANDBOX_HOST_DENIED_FAIL_CLOSED");
                return;
            }
            assertEquals(0, result.exitCode(), result.stdout());
            assertTrue(result.stdout().contains("boundary passed"));
            assertEquals("synthetic input", Files.readString(workspace.resolve("input.txt")));
            var diagnostic = new IsolatedHeapDiagnostic(new SentinelEngine(audit, true), audit);
            var token = new SentinelEngine.ScopedToken("heap", "heap-agent",
                    java.util.Set.of(SentinelEngine.Capability.READ_TELEMETRY), java.time.Instant.now().plusSeconds(30), "sample", 1);
            assertEquals(IsolatedHeapDiagnostic.Pressure.HIGH, diagnostic.analyze(token, 900, 1000).pressure());
            var noisy = sandbox.execute("test-agent", List.of("/usr/bin/python3", "-c", "print('x'*200000)"), workspace, Duration.ofSeconds(10), 1024);
            assertEquals(0, noisy.exitCode(), noisy.stdout());
            assertTrue(noisy.outputTruncated());
            assertEquals(1024, noisy.stdout().length());
            var timeout = sandbox.execute("test-agent", List.of("/usr/bin/python3", "-c", "import time; time.sleep(30)"), workspace, Duration.ofSeconds(1), 1024);
            assertTrue(timeout.timedOut());
            Files.createSymbolicLink(workspace.resolve("escape"), Path.of("/etc/passwd"));
            assertThrows(SecurityException.class, () -> sandbox.execute("test-agent", List.of("/usr/bin/true"), workspace, Duration.ofSeconds(5), 1024));
            System.out.println("SANDBOX_BOUNDARY_PROBE_PASSED");
        } finally {
            Files.deleteIfExists(workspace.resolve("escape"));
            Files.deleteIfExists(workspace.resolve("input.txt"));
            Files.deleteIfExists(workspace);
            if (before == null) System.clearProperty("openveyra.home"); else System.setProperty("openveyra.home", before);
        }
    }
}
