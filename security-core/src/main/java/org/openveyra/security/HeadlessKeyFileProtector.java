package org.openveyra.security;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Explicit passphrase-protected master key file for offline/headless installations.
 * The file contains only format bytes, random salt/nonce, and an authenticated
 * AES-256-GCM wrapping of a separately generated random master key.
 * Neither environment variables nor a plaintext-key fallback are used here.
 */
public final class HeadlessKeyFileProtector implements KeyProtector, AutoCloseable {
    private static final byte[] MAGIC = "OPENVEYRA-KEYFILE-V1\n".getBytes(StandardCharsets.US_ASCII);
    // Version 1 has a fixed work factor. Future formats must explicitly migrate.
    private static final int ITERATIONS = 600_000;
    private static final int SALT_BYTES = 32;
    private static final int NONCE_BYTES = 12;
    private static final int KEY_BYTES = 32;
    private static final int TAG_BYTES = 16;
    private static final int HEADER_BYTES = MAGIC.length + Integer.BYTES + SALT_BYTES + NONCE_BYTES;
    static final int FILE_BYTES = HEADER_BYTES + KEY_BYTES + TAG_BYTES;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final Path keyFile;
    private final char[] passphrase;
    private boolean closed;

    /** Caller retains responsibility for clearing its own passphrase array. */
    public HeadlessKeyFileProtector(Path keyFile, char[] passphrase) {
        if (keyFile == null || passphrase == null || passphrase.length < 12 || passphrase.length > 4096)
            throw new IllegalArgumentException("A key path and passphrase of 12–4096 characters are required");
        this.keyFile = keyFile.toAbsolutePath().normalize();
        if (this.keyFile.getParent() == null) throw new IllegalArgumentException("Key file must have a parent");
        this.passphrase = passphrase.clone();
    }

    @Override public String name() { return "headless-encrypted-keyfile-v1"; }

    @Override public synchronized boolean isAvailable() {
        if (closed) return false;
        try {
            Cipher.getInstance("AES/GCM/NoPadding");
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return Cipher.getMaxAllowedKeyLength("AES") >= 256;
        } catch (GeneralSecurityException e) { return false; }
    }

    @Override public synchronized SecretKey unlock() throws GeneralSecurityException {
        return unlockOrCreate(false);
    }

    /** Only an explicit create may initialize a missing key; corrupt files are never replaced. */
    public synchronized SecretKey unlockOrCreate(boolean createIfMissing) throws GeneralSecurityException {
        if (!isAvailable()) throw new GeneralSecurityException("Headless key protector unavailable");
        try {
            FileVaultStore.checkPath(keyFile.getParent(), createIfMissing);
            if (Files.exists(keyFile, LinkOption.NOFOLLOW_LINKS)) return load();
            if (!createIfMissing) throw new GeneralSecurityException("Headless master key file is missing");

            Path marker = keyFile.resolveSibling(keyFile.getFileName() + ".creating");
            // Cooperating processes cannot create divergent master keys for the same file.
            Files.createFile(marker);
            byte[] raw = new byte[KEY_BYTES];
            try {
                FileVaultStore.restrictOwnerOnly(marker);
                if (Files.exists(keyFile, LinkOption.NOFOLLOW_LINKS)) return load();
                RANDOM.nextBytes(raw);
                byte[] sealed = wrap(raw);
                FileVaultStore.writePrivateAtomic(keyFile, sealed, false);
                return new SecretKeySpec(raw, "AES");
            } finally {
                Arrays.fill(raw, (byte) 0);
                Files.deleteIfExists(marker);
            }
        } catch (IOException | SecurityException | IllegalArgumentException e) {
            throw new GeneralSecurityException("Headless key file operation refused", e);
        }
    }

    /**
     * Change only the keyfile protection, never the data key. Existing backups
     * remain readable. No missing-key initialization and no plaintext temp file.
     * The caller owns and must wipe both input arrays.
     */
    public synchronized void changePassphrase(char[] replacement) throws GeneralSecurityException {
        if (!isAvailable() || Arrays.equals(passphrase, replacement))
            throw new GeneralSecurityException("A different passphrase is required");
        try (var next = new HeadlessKeyFileProtector(keyFile, replacement)) {
            FileVaultStore.checkPath(keyFile.getParent(), false);
            Path marker = keyFile.resolveSibling(keyFile.getFileName() + ".creating");
            Files.createFile(marker);
            byte[] raw = null, check = null;
            try {
                FileVaultStore.restrictOwnerOnly(marker);
                raw = load().getEncoded();
                byte[] sealed = next.wrap(raw);
                check = next.unwrap(sealed).getEncoded();
                if (!java.security.MessageDigest.isEqual(raw, check))
                    throw new GeneralSecurityException("Keyfile verification failed");
                FileVaultStore.writePrivateAtomic(keyFile, sealed, true);
                close();
            } finally {
                if (raw != null) Arrays.fill(raw, (byte)0);
                if (check != null) Arrays.fill(check, (byte)0);
                Files.deleteIfExists(marker);
            }
        } catch (IOException | SecurityException | IllegalArgumentException ex) {
            throw new GeneralSecurityException("Keyfile update refused", ex);
        }
    }

    private SecretKey load() throws IOException, GeneralSecurityException {
        return unwrap(FileVaultStore.readPrivateBounded(keyFile, FILE_BYTES));
    }

    private SecretKey unwrap(byte[] sealed) throws GeneralSecurityException {
        if (sealed.length != FILE_BYTES) throw new GeneralSecurityException("Invalid headless key file format");
        ByteBuffer bytes = ByteBuffer.wrap(sealed);
        byte[] magic = new byte[MAGIC.length];
        bytes.get(magic);
        int iterations = bytes.getInt();
        if (!Arrays.equals(magic, MAGIC) || iterations != ITERATIONS)
            throw new GeneralSecurityException("Unsupported headless key file format");
        byte[] salt = new byte[SALT_BYTES], nonce = new byte[NONCE_BYTES];
        bytes.get(salt);
        bytes.get(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, wrappingKey(salt), new GCMParameterSpec(TAG_BYTES * 8, nonce));
        cipher.updateAAD(sealed, 0, HEADER_BYTES);
        byte[] raw = cipher.doFinal(sealed, HEADER_BYTES, KEY_BYTES + TAG_BYTES);
        try {
            if (raw.length != KEY_BYTES) throw new GeneralSecurityException("Invalid master key size");
            return new SecretKeySpec(raw, "AES");
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    private byte[] wrap(byte[] raw) throws GeneralSecurityException {
        byte[] salt = new byte[SALT_BYTES], nonce = new byte[NONCE_BYTES];
        RANDOM.nextBytes(salt);
        RANDOM.nextBytes(nonce);
        byte[] header = ByteBuffer.allocate(HEADER_BYTES)
                .put(MAGIC).putInt(ITERATIONS).put(salt).put(nonce).array();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, wrappingKey(salt), new GCMParameterSpec(TAG_BYTES * 8, nonce));
        cipher.updateAAD(header);
        byte[] ciphertext = cipher.doFinal(raw);
        return ByteBuffer.allocate(FILE_BYTES).put(header).put(ciphertext).array();
    }

    private SecretKey wrappingKey(byte[] salt) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(passphrase, salt, ITERATIONS, 256);
        try {
            byte[] encoded = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            try { return new SecretKeySpec(encoded, "AES"); }
            finally { Arrays.fill(encoded, (byte) 0); }
        } finally {
            spec.clearPassword();
        }
    }

    @Override public synchronized void close() {
        Arrays.fill(passphrase, '\0');
        closed = true;
    }
}
