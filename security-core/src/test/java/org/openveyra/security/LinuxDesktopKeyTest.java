package org.openveyra.security;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.*;
import java.nio.file.Path;
import java.security.*;
import java.util.*;
import java.util.concurrent.TimeUnit;
import static org.junit.jupiter.api.Assertions.*;

class LinuxDesktopKeyTest {
    private static final UUID ID = UUID.randomUUID();

    /** A synthetic pipe only. Do not probe or access the test runner's desktop keyring. */
    private static final class Reply extends Process {
        final ByteArrayInputStream response;
        final ByteArrayOutputStream input = new ByteArrayOutputStream();
        boolean alive, killed;
        int status;
        Reply(String encoded) { response = new ByteArrayInputStream(encoded.getBytes(java.nio.charset.StandardCharsets.US_ASCII)); }
        public OutputStream getOutputStream() { return input; }
        public InputStream getInputStream() { return response; }
        public InputStream getErrorStream() { throw new AssertionError("must not read diagnostics"); }
        public int waitFor() { throw new AssertionError("unbounded wait"); }
        public boolean waitFor(long time, TimeUnit unit) {
            assertEquals(10,unit.toSeconds(time));
            return !alive;
        }
        public int exitValue() { return status; }
        public void destroy() { alive = false; killed = true; }
        public boolean isAlive() { return alive; }
    }

    private static String pin(byte[] raw) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw));
    }

    @Test void configurationRequiresIdentityNotAnAvailabilityHint() {
        for (boolean enabled : List.of(false, true)) {
            var legacy = new KeyProtector.LinuxSecretServiceKeyProtector(enabled);
            assertFalse(legacy.isAvailable());
            assertThrows(GeneralSecurityException.class, legacy::unlock);
        }
        assertThrows(IllegalArgumentException.class, () -> new LinuxDesktopKey(null,"a".repeat(64)));
        assertThrows(IllegalArgumentException.class, () -> new LinuxDesktopKey(ID,"invalid"));
    }

    @Test void fixedReadOnlySelectorCannotInheritOtherCredentials() {
        var command = new LinuxDesktopKey(ID, "1".repeat(64)).command(Path.of("/run/user/1001"));
        assertEquals(List.of(Path.of("/usr/bin/secret-tool").toString(),"lookup","application","org.openveyra.vault",
                "purpose","master-key-v1","vault-id",ID.toString()), command.command());
        assertEquals(Set.of("PATH","XDG_RUNTIME_DIR","DBUS_SESSION_BUS_ADDRESS","LC_ALL"),command.environment().keySet());
        assertEquals(ProcessBuilder.Redirect.DISCARD, command.redirectError());
        assertFalse(command.redirectErrorStream());
        assertEquals(ProcessBuilder.Redirect.PIPE,command.redirectOutput());
    }

    @Test void matchingKeyReloadsAnActualSealedVault(@TempDir Path dir) throws Exception {
        var generated = new byte[32];
        new SecureRandom().nextBytes(generated);
        var key = new LinuxDesktopKey(ID,pin(generated));
        String payload = Base64.getEncoder().encodeToString(generated);
        var pipe = new Reply(payload);
        var audit = new AuditLedger();
        var vault = new LocalVault(key.receive(pipe),audit);
        assertEquals(0,pipe.input.size());
        vault.putScoped("fixture","test","synthetic-value".toCharArray());
        var store = new FileVaultStore(dir.resolve("fixture.vault"));
        store.save(Map.of("fixture/test",vault.exportScopedSealed("fixture","test")));
        var loaded = store.loadInto(key.receive(new Reply(payload + "\n")),audit);
        assertEquals("synthetic-value",loaded.getScopedInternal("fixture","test"));
        assertTrue(audit.verifyIntegrity());
    }

    @Test void wrongKeyMalformedOversizedAndTimedOutRepliesFailWithoutDisclosure() throws Exception {
        var raw = new byte[32];
        new SecureRandom().nextBytes(raw);
        String valid = Base64.getEncoder().encodeToString(raw);
        var key = new LinuxDesktopKey(ID,pin(raw));
        for (var content : List.of("", "?",valid.substring(0,43), valid + "\n\n", valid + " ",
                "!".repeat(44), Base64.getEncoder().encodeToString(new byte[32]), valid + valid)) {
            var failure = assertThrows(GeneralSecurityException.class, () -> key.receive(new Reply(content)));
            assertEquals("Pinned OpenVeyra desktop key unavailable",failure.getMessage());
            assertNull(failure.getCause());
        }
        var failed = new Reply(valid);
        failed.status = 1;
        assertThrows(GeneralSecurityException.class, () -> key.receive(failed));
        var busy = new Reply(valid);
        busy.alive = true;
        assertThrows(GeneralSecurityException.class, () -> key.receive(busy));
        assertTrue(busy.killed);
    }
}
