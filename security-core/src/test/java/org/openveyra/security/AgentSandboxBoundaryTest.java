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
            var sandbox = new AgentSandbox(AgentSandbox.detectVerifiedBackend(), new AuditLedger());
            String probe = """
                import socket, os, errno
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
            assertEquals(0, result.exitCode(), result.stdout());
            assertTrue(result.stdout().contains("boundary passed"));
            assertEquals("synthetic input", Files.readString(workspace.resolve("input.txt")));
            var noisy = sandbox.execute("test-agent", List.of("/usr/bin/python3", "-c", "print('x'*200000)"), workspace, Duration.ofSeconds(10), 1024);
            assertEquals(0, noisy.exitCode(), noisy.stdout());
            assertTrue(noisy.outputTruncated());
            assertEquals(1024, noisy.stdout().length());
            var timeout = sandbox.execute("test-agent", List.of("/usr/bin/python3", "-c", "import time; time.sleep(30)"), workspace, Duration.ofSeconds(1), 1024);
            assertTrue(timeout.timedOut());
            Files.createSymbolicLink(workspace.resolve("escape"), Path.of("/etc/passwd"));
            assertThrows(SecurityException.class, () -> sandbox.execute("test-agent", List.of("/usr/bin/true"), workspace, Duration.ofSeconds(5), 1024));
        } finally {
            Files.deleteIfExists(workspace.resolve("escape"));
            Files.deleteIfExists(workspace.resolve("input.txt"));
            Files.deleteIfExists(workspace);
            if (before == null) System.clearProperty("openveyra.home"); else System.setProperty("openveyra.home", before);
        }
    }
}
