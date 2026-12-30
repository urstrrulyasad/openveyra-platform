package org.openveyra.security;

import javax.crypto.SecretKey;
import java.security.GeneralSecurityException;

/**
 * Platform key-protection SPI for LocalVault master keys.
 * Implementations: PassphraseKeyProtector (PBKDF2WithHmacSHA256) and platform OS keystores
 * (Windows DPAPI / Linux Secret Service / Enterprise HSM). Never falls back to plaintext keys.
 */
public interface KeyProtector {
    String name();
    boolean isAvailable();
    SecretKey unlock() throws GeneralSecurityException;

    final class PassphraseKeyProtector implements KeyProtector {
        private final char[] passphrase;
        private final byte[] salt;

        public PassphraseKeyProtector(char[] passphrase, byte[] salt) {
            this.passphrase = passphrase.clone();
            this.salt = salt.clone();
        }

        @Override public String name() { return "pbkdf2-passphrase"; }
        @Override public boolean isAvailable() { return passphrase.length >= 12 && salt.length >= 16; }
        @Override public SecretKey unlock() throws GeneralSecurityException {
            return LocalVault.deriveKey(passphrase, salt);
        }
    }

    /**
     * Real Windows DPAPI (CurrentUser scope) master-key protector backed by
     * {@code System.Security.Cryptography.ProtectedData}. Stores ONLY the DPAPI-wrapped
     * 32-byte AES master key blob on disk with owner-only ACLs. Never stores plaintext keys.
     */
    final class WindowsDpapiKeyProtector implements KeyProtector {
        private final java.nio.file.Path keyBlobPath;

        public WindowsDpapiKeyProtector(boolean ignoredLegacyFlag) {
            this(java.nio.file.Path.of(System.getProperty("user.home"), ".openveyra", "vault-master.dpapi"));
        }

        public WindowsDpapiKeyProtector(java.nio.file.Path keyBlobPath) {
            this.keyBlobPath = keyBlobPath.toAbsolutePath().normalize();
        }

        @Override public String name() { return "windows-dpapi"; }

        @Override public boolean isAvailable() {
            return System.getProperty("os.name", "").toLowerCase().contains("win");
        }

        @Override public SecretKey unlock() throws GeneralSecurityException {
            return unlockOrCreate(false);
        }

        public SecretKey unlockOrCreate(boolean createIfMissing) throws GeneralSecurityException {
            if (!isAvailable()) {
                throw new GeneralSecurityException("Windows DPAPI is only available on Windows (fail-closed)");
            }
            try {
                if (java.nio.file.Files.exists(keyBlobPath, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                    if (java.nio.file.Files.isSymbolicLink(keyBlobPath)) {
                        throw new GeneralSecurityException("Refusing DPAPI key blob symlink");
                    }
                    String protectedB64 = java.nio.file.Files.readString(keyBlobPath, java.nio.charset.StandardCharsets.UTF_8).trim();
                    byte[] raw = runDpapi("unprotect", protectedB64);
                    if (raw.length != 32) {
                        throw new GeneralSecurityException("Unwrapped DPAPI master key must be 32 bytes");
                    }
                    try {
                        return new javax.crypto.spec.SecretKeySpec(raw, "AES");
                    } finally {
                        java.util.Arrays.fill(raw, (byte) 0);
                    }
                }
                if (!createIfMissing) {
                    throw new GeneralSecurityException("DPAPI key blob missing: " + keyBlobPath.getFileName());
                }
                byte[] fresh = new byte[32];
                new java.security.SecureRandom().nextBytes(fresh);
                try {
                    String b64Plain = java.util.Base64.getEncoder().encodeToString(fresh);
                    String protectedB64 = new String(runDpapi("protect", b64Plain), java.nio.charset.StandardCharsets.UTF_8);
                    java.nio.file.Path parent = keyBlobPath.getParent();
                    if (parent != null) java.nio.file.Files.createDirectories(parent);
                    java.nio.file.Files.writeString(keyBlobPath, protectedB64, java.nio.charset.StandardCharsets.UTF_8);
                    FileVaultStore.restrictOwnerOnly(keyBlobPath);
                    return new javax.crypto.spec.SecretKeySpec(fresh, "AES");
                } finally {
                    java.util.Arrays.fill(fresh, (byte) 0);
                }
            } catch (java.io.IOException | InterruptedException e) {
                if (e instanceof InterruptedException) Thread.currentThread().interrupt();
                throw new GeneralSecurityException("Windows DPAPI operation failed", e);
            }
        }

        private static byte[] runDpapi(String op, String inputB64) throws GeneralSecurityException, java.io.IOException, InterruptedException {
            if (!"protect".equals(op) && !"unprotect".equals(op)) {
                throw new IllegalArgumentException("Invalid DPAPI operation");
            }
            String script = "Add-Type -AssemblyName System.Security; "
                    + "$in=[Console]::In.ReadToEnd().Trim(); "
                    + "$bytes=[Convert]::FromBase64String($in); "
                    + "$entropy=[Text.Encoding]::UTF8.GetBytes('openveyra-vault-v1'); "
                    + ("protect".equals(op)
                        ? "$out=[System.Security.Cryptography.ProtectedData]::Protect($bytes,$entropy,[System.Security.Cryptography.DataProtectionScope]::CurrentUser); [Console]::Out.Write([Convert]::ToBase64String($out))"
                        : "$out=[System.Security.Cryptography.ProtectedData]::Unprotect($bytes,$entropy,[System.Security.Cryptography.DataProtectionScope]::CurrentUser); [Console]::Out.Write([Convert]::ToBase64String($out))");
            Process proc = new ProcessBuilder("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
                    .redirectErrorStream(false)
                    .start();
            try (java.io.OutputStream stdin = proc.getOutputStream()) {
                stdin.write(inputB64.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
            boolean finished = proc.waitFor(10, java.util.concurrent.TimeUnit.SECONDS);
            if (!finished) {
                proc.destroyForcibly();
                throw new GeneralSecurityException("Windows DPAPI helper timed out");
            }
            String stdout = new String(proc.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8).trim();
            if (proc.exitValue() != 0 || stdout.isEmpty()) {
                throw new GeneralSecurityException("Windows DPAPI " + op + " failed (exit=" + proc.exitValue() + ")");
            }
            return "protect".equals(op)
                    ? stdout.getBytes(java.nio.charset.StandardCharsets.UTF_8)
                    : java.util.Base64.getDecoder().decode(stdout);
        }
    }

    /** Explicit Linux Secret Service adapter boundary — fails closed until libsecret/dbus binding is configured. */
    final class LinuxSecretServiceKeyProtector implements KeyProtector {
        private final boolean secretServiceAvailable;

        public LinuxSecretServiceKeyProtector(boolean secretServiceAvailable) {
            this.secretServiceAvailable = secretServiceAvailable;
        }

        @Override public String name() { return "linux-secret-service"; }
        @Override public boolean isAvailable() {
            return secretServiceAvailable && System.getProperty("os.name", "").toLowerCase().contains("linux");
        }
        @Override public SecretKey unlock() throws GeneralSecurityException {
            if (!isAvailable()) {
                throw new GeneralSecurityException("Linux Secret Service unavailable (fail-closed)");
            }
            throw new GeneralSecurityException("Linux Secret Service unlock requires configured D-Bus/libsecret binding");
        }
    }
}
