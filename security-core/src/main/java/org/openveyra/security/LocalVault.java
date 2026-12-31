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
 * Local AES-256-GCM encrypted credential vault with PBKDF2WithHmacSHA256 key derivation,
 * versioned envelope format (v1:<base64>), per-scope isolation, credential access auditing,
 * key rotation, and fail-closed decryption. Never exposes raw secrets to AI models or logs.
 */
public final class LocalVault {
    public static final String ENVELOPE_PREFIX = "v1:";
    private static final int SALT_BYTES = 16;
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final int PBKDF2_ITERATIONS = 120_000;
    private static final int MAX_SEALED_LENGTH = 65_536;
    private static final SecureRandom RNG = new SecureRandom();

    private volatile SecretKey masterKey;
    private final AuditLedger audit;
    private final Map<String, byte[]> encryptedStore = new ConcurrentHashMap<>();

    public LocalVault(SecretKey masterKey) {
        this(masterKey, null);
    }

    public LocalVault(SecretKey masterKey, AuditLedger audit) {
        if (masterKey == null || masterKey.getEncoded().length != 32) {
            throw new IllegalArgumentException("AES-256 master key (32 bytes) required");
        }
        this.masterKey = masterKey;
        this.audit = audit;
    }

    public static byte[] generateSalt() {
        byte[] salt = new byte[SALT_BYTES];
        RNG.nextBytes(salt);
        return salt;
    }

    public static SecretKey deriveKey(char[] passphrase, byte[] salt) throws GeneralSecurityException {
        if (passphrase == null || passphrase.length < 12 || passphrase.length > 4096 || salt == null || salt.length < SALT_BYTES || salt.length > 64) {
            throw new IllegalArgumentException("Passphrase must be at least 12 characters");
        }
        PBEKeySpec spec = new PBEKeySpec(passphrase, salt, PBKDF2_ITERATIONS, 256);
        try {
            byte[] encoded = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            try { return new SecretKeySpec(encoded, "AES"); }
            finally { Arrays.fill(encoded, (byte) 0); }
        } finally {
            spec.clearPassword();
        }
    }

    public void put(String name, char[] secret) throws GeneralSecurityException {
        putScoped("default", name, secret);
    }

    public synchronized void putScoped(String scope, String name, char[] secret) throws GeneralSecurityException {
        String keyId = scopedKey(scope, name);
        if (secret == null || secret.length > 16_000) {
            throw new IllegalArgumentException("Secret required");
        }
        encryptAndStore(keyId, masterKey, secret);
        recordAudit(scope, "VAULT_PUT", "ALLOW", name);
    }

    /** Retrieves raw secret for trusted internal brokering only; never expose to AI models. */
    public String getInternal(String name) throws GeneralSecurityException {
        return getScopedInternal("default", name);
    }

    public synchronized String getScopedInternal(String scope, String name) throws GeneralSecurityException {
        String keyId = scopedKey(scope, name);
        byte[] packed = encryptedStore.get(keyId);
        if (packed == null || packed.length <= IV_BYTES) {
            recordAudit(scope, "VAULT_GET", "DENY", "unavailable:" + name);
            throw new GeneralSecurityException("Secret unavailable");
        }
        String result = decrypt(keyId, masterKey, packed);
        recordAudit(scope, "VAULT_GET", "ALLOW", name);
        return result;
    }

    /** Re-encrypts every stored credential under a new AES-256 master key atomically per entry. */
    public synchronized void rotateMasterKey(SecretKey newMasterKey) throws GeneralSecurityException {
        if (newMasterKey == null || newMasterKey.getEncoded().length != 32) {
            throw new IllegalArgumentException("New AES-256 master key (32 bytes) required");
        }
        Map<String, byte[]> reencrypted = new ConcurrentHashMap<>();
        for (Map.Entry<String, byte[]> entry : encryptedStore.entrySet()) {
            byte[] bytes = decryptBytes(entry.getKey(), masterKey, entry.getValue());
            java.nio.CharBuffer decoded = StandardCharsets.UTF_8.decode(java.nio.ByteBuffer.wrap(bytes));
            char[] plain = new char[decoded.remaining()];
            decoded.get(plain);
            try {
                reencrypted.put(entry.getKey(), encrypt(entry.getKey(), newMasterKey, plain));
            } finally {
                Arrays.fill(bytes, (byte)0);
                Arrays.fill(plain, '\0');
                if (decoded.hasArray()) Arrays.fill(decoded.array(), '\0');
            }
        }
        encryptedStore.clear();
        encryptedStore.putAll(reencrypted);
        this.masterKey = newMasterKey;
        recordAudit("system", "VAULT_ROTATE", "ALLOW", "rotated=" + reencrypted.size());
    }

    public String exportSealed(String name) {
        return exportScopedSealed("default", name);
    }

    public synchronized String exportScopedSealed(String scope, String name) {
        byte[] packed = encryptedStore.get(scopedKey(scope, name));
        if (packed == null) {
            throw new IllegalArgumentException("Unknown secret");
        }
        return ENVELOPE_PREFIX + Base64.getEncoder().encodeToString(packed);
    }

    public void importSealed(String name, String envelope) {
        importScopedSealed("default", name, envelope);
    }

    public synchronized void importScopedSealed(String scope, String name, String envelope) {
        if (envelope == null || !envelope.startsWith(ENVELOPE_PREFIX) || envelope.length() > MAX_SEALED_LENGTH) {
            throw new IllegalArgumentException("Unsupported or oversized sealed vault envelope");
        }
        byte[] decoded = Base64.getDecoder().decode(envelope.substring(ENVELOPE_PREFIX.length()));
        if (decoded.length < IV_BYTES + TAG_BITS / 8) {
            throw new IllegalArgumentException("Invalid sealed ciphertext");
        }
        encryptedStore.put(scopedKey(scope, name), decoded);
    }

    /** Verify ciphertext authentication before exposing a reloaded vault. */
    synchronized void verifyScopedSealed(String scope, String name) throws GeneralSecurityException {
        String keyId = scopedKey(scope, name);
        byte[] packed = encryptedStore.get(keyId);
        if (packed == null) throw new GeneralSecurityException("Secret unavailable");
        byte[] plaintext = decryptBytes(keyId, masterKey, packed);
        Arrays.fill(plaintext, (byte) 0);
    }

    public void delete(String name) {
        deleteScoped("default", name);
    }

    public synchronized void deleteScoped(String scope, String name) {
        byte[] removed = encryptedStore.remove(scopedKey(scope, name));
        if (removed != null) {
            Arrays.fill(removed, (byte) 0);
        }
        recordAudit(scope, "VAULT_DELETE", "ALLOW", name);
    }

    public static String redact(String text, String secretValue) {
        if (text == null || secretValue == null || secretValue.isEmpty()) {
            return text;
        }
        return text.replace(secretValue, "[REDACTED]");
    }

    private void encryptAndStore(String keyId, SecretKey key, char[] secret) throws GeneralSecurityException {
        encryptedStore.put(keyId, encrypt(keyId, key, secret));
    }

    private static byte[] encrypt(String keyId, SecretKey key, char[] secret) throws GeneralSecurityException {
        byte[] iv = new byte[IV_BYTES];
        RNG.nextBytes(iv);
        java.nio.ByteBuffer encoded = StandardCharsets.UTF_8.encode(java.nio.CharBuffer.wrap(secret));
        byte[] plain = new byte[encoded.remaining()];
        encoded.get(plain);
        if (encoded.hasArray()) Arrays.fill(encoded.array(), (byte)0);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(keyId.getBytes(StandardCharsets.UTF_8));
            byte[] ciphertext = cipher.doFinal(plain);
            ByteBuffer packed = ByteBuffer.allocate(iv.length + ciphertext.length);
            packed.put(iv).put(ciphertext);
            return packed.array();
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    private static String decrypt(String keyId, SecretKey key, byte[] packed) throws GeneralSecurityException {
        byte[] plaintext = decryptBytes(keyId, key, packed);
        try { return new String(plaintext, StandardCharsets.UTF_8); }
        finally { Arrays.fill(plaintext, (byte) 0); }
    }

    private static byte[] decryptBytes(String keyId, SecretKey key, byte[] packed) throws GeneralSecurityException {
        byte[] iv = Arrays.copyOfRange(packed, 0, IV_BYTES);
        byte[] ciphertext = Arrays.copyOfRange(packed, IV_BYTES, packed.length);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
        cipher.updateAAD(keyId.getBytes(StandardCharsets.UTF_8));
        return cipher.doFinal(ciphertext);
    }

    private static String scopedKey(String scope, String name) {
        if (scope == null || !scope.matches("[a-zA-Z0-9_.-]{1,48}")
                || name == null || !name.matches("[a-zA-Z0-9_.-]{1,64}")) {
            throw new IllegalArgumentException("Invalid vault scope or secret name");
        }
        return scope + "/" + name;
    }

    private void recordAudit(String actor, String action, String decision, String detail) {
        if (audit != null) {
            audit.append(System.currentTimeMillis(), actor, action, decision, detail);
        }
    }
}
