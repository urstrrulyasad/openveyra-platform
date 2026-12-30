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

    /** Explicit Windows DPAPI adapter boundary — fails closed until native DPAPI binding is configured. */
    final class WindowsDpapiKeyProtector implements KeyProtector {
        private final boolean nativeBindingPresent;

        public WindowsDpapiKeyProtector(boolean nativeBindingPresent) {
            this.nativeBindingPresent = nativeBindingPresent;
        }

        @Override public String name() { return "windows-dpapi"; }
        @Override public boolean isAvailable() {
            return nativeBindingPresent && System.getProperty("os.name", "").toLowerCase().contains("win");
        }
        @Override public SecretKey unlock() throws GeneralSecurityException {
            if (!isAvailable()) {
                throw new GeneralSecurityException("Windows DPAPI native binding unavailable (fail-closed)");
            }
            throw new GeneralSecurityException("DPAPI unlock requires configured native binding");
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
