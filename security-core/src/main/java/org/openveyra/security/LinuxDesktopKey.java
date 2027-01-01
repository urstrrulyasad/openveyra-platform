package org.openveyra.security;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

/** Fixed libsecret lookup for a provisioned OpenVeyra vault. Never stores or replaces keys. */
final class LinuxDesktopKey {
    private static final Path TOOL = Path.of("/usr/bin/secret-tool");
    private final UUID id;
    private final byte[] pin;

    LinuxDesktopKey(UUID id, String expectedSha256) {
        if (id == null || expectedSha256 == null || !expectedSha256.matches("[a-f0-9]{64}"))
            throw new IllegalArgumentException("Vault ID and SHA-256 key fingerprint required");
        this.id = id;
        pin = HexFormat.of().parseHex(expectedSha256);
    }

    boolean available() {
        try {
            checkedRuntime();
            return true;
        } catch (IOException | RuntimeException unavailable) {
            return false;
        }
    }

    private static void trustedSystemPath(Path path, boolean directory) throws IOException {
        var a = Files.readAttributes(path, "unix:uid,mode,isDirectory,isRegularFile", NOFOLLOW_LINKS);
        if ((int)a.get("uid") != 0 || ((int)a.get("mode") & 06022) != 0
                || !(boolean)a.get(directory ? "isDirectory" : "isRegularFile")) throw new IOException();
    }

    private static Path checkedRuntime() throws IOException {
        if (!"Linux".equals(System.getProperty("os.name"))) throw new IOException();
        for (Path p = TOOL; p != null; p = p.getParent()) trustedSystemPath(p, !p.equals(TOOL));
        if (!Files.isExecutable(TOOL)) throw new IOException();
        int uid = (int)Files.getAttribute(Path.of("/proc/self"), "unix:uid");
        if (uid <= 0) throw new IOException();
        trustedSystemPath(Path.of("/run"), true);
        trustedSystemPath(Path.of("/run/user"), true);
        Path runtime = Path.of("/run/user", Integer.toString(uid));
        var dir = Files.readAttributes(runtime, "unix:uid,mode,isDirectory", NOFOLLOW_LINKS);
        if (!(boolean)dir.get("isDirectory") || (int)dir.get("uid") != uid || ((int)dir.get("mode") & 0777) != 0700)
            throw new IOException();
        var bus = Files.readAttributes(runtime.resolve("bus"), "unix:uid,mode", NOFOLLOW_LINKS);
        if ((int)bus.get("uid") != uid || ((int)bus.get("mode") & 0170000) != 0140000)
            throw new IOException();
        return runtime;
    }

    ProcessBuilder command(Path runtime) {
        var helper = new ProcessBuilder(TOOL.toString(), "lookup", "application", "org.openveyra.vault",
                "purpose", "master-key-v1", "vault-id", id.toString()).directory(Path.of("/").toFile());
        helper.environment().clear();
        helper.environment().putAll(Map.of("PATH", "/usr/bin:/bin", "LC_ALL", "C",
                "XDG_RUNTIME_DIR", runtime.toString(), "DBUS_SESSION_BUS_ADDRESS", "unix:path=" + runtime.resolve("bus")));
        return helper.redirectError(ProcessBuilder.Redirect.DISCARD);
    }

    SecretKey unlock() throws GeneralSecurityException {
        try {
            return receive(command(checkedRuntime()).start());
        } catch (IOException | RuntimeException e) {
            throw refused();
        }
    }

    SecretKey receive(Process process) throws GeneralSecurityException {
        byte[] response = new byte[46];
        byte[] encoded = null, raw = null, canonical = null;
        try (var stdout = process.getInputStream()) {
            process.getOutputStream().close();
            // A valid response fits in one pipe write; an oversized writer times out.
            if (!process.waitFor(10, TimeUnit.SECONDS) || process.exitValue() != 0) throw refused();
            int count = stdout.readNBytes(response, 0, response.length);
            if (count != 44 && !(count == 45 && response[44] == '\n')) throw refused();
            encoded = Arrays.copyOf(response, 44);
            raw = Base64.getDecoder().decode(encoded);
            canonical = Base64.getEncoder().encode(raw);
            if (raw.length != 32 || !MessageDigest.isEqual(canonical, encoded)
                    || !MessageDigest.isEqual(pin, MessageDigest.getInstance("SHA-256").digest(raw)))
                throw refused();
            return new SecretKeySpec(raw, "AES");
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw refused();
        } catch (IOException | RuntimeException rejected) {
            throw refused();
        } finally {
            Arrays.fill(response, (byte)0);
            if (encoded != null) Arrays.fill(encoded, (byte)0);
            if (raw != null) Arrays.fill(raw, (byte)0);
            if (canonical != null) Arrays.fill(canonical, (byte)0);
            if (process.isAlive()) process.destroyForcibly();
        }
    }

    private static GeneralSecurityException refused() {
        return new GeneralSecurityException("Pinned OpenVeyra desktop key unavailable");
    }
}
