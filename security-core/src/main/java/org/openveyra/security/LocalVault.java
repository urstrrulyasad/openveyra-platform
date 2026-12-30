package org.openveyra.security;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Local AES-256-GCM encrypted credential vault with PBKDF2WithHmacSHA256 key derivation.
 * Fail-closed on tamper/wrong key. Raw secrets are never logged or exposed to AI models.
 */
public final class LocalVault {
    private static final int SALT_BYTES = 16;
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final int PBKDF2_ITERATIONS = 120_000;
    private static final SecureRandom RNG = new SecureRandom();

    private final SecretKey masterKey;
    private final Map<String, byte[]> encryptedStore = new ConcurrentHashMap<>();

    public LocalVault(SecretKey masterKey) {
        if (masterKey == null || masterKey.getEncoded().length != 32) {
            throw new IllegalArgumentException("AES-256 master key (32 bytes) required");
        }
        this.masterKey = masterKey;
    }

    public static byte[] generateSalt() {
        byte[] salt = new byte[SALT_BYTES];
        RNG.nextBytes(salt);
        return salt;
    }

    public static SecretKey deriveKey(char[] passphrase, byte[] salt) throws GeneralSecurityException {
        if (passphrase == null || passphrase.length < 12) {
            throw new IllegalArgumentException("Passphrase must be at least 12 characters");
        }
        PBEKeySpec spec = new PBEKeySpec(passphrase, salt, PBKDF2_ITERATIONS, 256);
        try {
            byte[] encoded = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            return new SecretKeySpec(encoded, "AES");
        } finally {
            spec.clearPassword();
        }
    }

    public void put(String name, char[] secret) throws GeneralSecurityException {
        if (name == null || !name.matches("[a-zA-Z0-9_.-]{1,64}") || secret == null) {
            throw new IllegalArgumentException("Invalid secret name or value");
        }
        byte[] iv = new byte[IV_BYTES];
        RNG.nextBytes(iv);
        byte[] plain = new String(secret).getBytes(StandardCharsets.UTF_8);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, masterKey, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(name.getBytes(StandardCharsets.UTF_8));
            byte[] ciphertext = cipher.doFinal(plain);
            ByteBuffer packed = ByteBuffer.allocate(iv.length + ciphertext.length);
            packed.put(iv).put(ciphertext);
            encryptedStore.put(name, packed.array());
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    /** Retrieves raw secret for trusted internal brokering only; never expose to AI models. */
    public String getInternal(String name) throws GeneralSecurityException {
        byte[] packed = encryptedStore.get(name);
        if (packed == null || packed.length <= IV_BYTES) {
            throw new GeneralSecurityException("Secret unavailable");
        }
        byte[] iv = Arrays.copyOfRange(packed, 0, IV_BYTES);
        byte[] ciphertext = Arrays.copyOfRange(packed, IV_BYTES, packed.length);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, masterKey, new GCMParameterSpec(TAG_BITS, iv));
        cipher.updateAAD(name.getBytes(StandardCharsets.UTF_8));
        byte[] plain = cipher.doFinal(ciphertext);
        try {
            return new String(plain, StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    public String exportSealed(String name) {
        byte[] packed = encryptedStore.get(name);
        if (packed == null) {
            throw new IllegalArgumentException("Unknown secret");
        }
        return Base64.getEncoder().encodeToString(packed);
    }

    public void importSealed(String name, String base64Sealed) {
        encryptedStore.put(name, Base64.getDecoder().decode(base64Sealed));
    }

    public void delete(String name) {
        encryptedStore.remove(name);
    }

    public static String redact(String text, String secretValue) {
        if (text == null || secretValue == null || secretValue.isEmpty()) {
            return text;
        }
        return text.replace(secretValue, "[REDACTED]");
    }
}
