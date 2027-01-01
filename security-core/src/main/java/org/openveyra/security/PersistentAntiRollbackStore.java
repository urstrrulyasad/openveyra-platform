package org.openveyra.security;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.HashSet;
import java.util.Set;
import java.util.TreeSet;

/**
 * Monotonic file-backed update state for cooperating processes on a trusted local filesystem.
 * Never recreate missing state on open. The operator must protect the directory and its ancestors
 * against non-cooperating writers (including processes running under the same OS identity).
 */
public final class PersistentAntiRollbackStore {
    private static final int MAX_BYTES = 65536;
    // Locks from different channels in a single JVM can throw OverlappingFileLockException.
    // Serialize the short state transactions locally as well as acquiring an OS file lock.
    private static final Object JVM_LOCK = new Object();
    private static final LinkOption NOFOLLOW = LinkOption.NOFOLLOW_LINKS;
    private final Path stateFile;
    private final Path lockFile;

    public record Snapshot(long sequence, Set<String> revokedKeys) {
        public Snapshot {
            if (sequence < 0) throw new IllegalArgumentException("Negative sequence");
            revokedKeys = Set.copyOf(revokedKeys);
            if (!revokedKeys.stream().allMatch(PersistentAntiRollbackStore::validKey))
                throw new IllegalArgumentException("Invalid key identifier");
        }
    }

    public PersistentAntiRollbackStore(Path stateFile) throws IOException {
        this(stateFile, false, 0);
    }

    /** Explicit one-time provisioning; never overwrites an existing state, even if corrupt. */
    public static PersistentAntiRollbackStore initialize(Path stateFile, long initialSequence) throws IOException {
        if (initialSequence < 0) throw new IllegalArgumentException("Negative sequence");
        return new PersistentAntiRollbackStore(stateFile, true, initialSequence);
    }

    private PersistentAntiRollbackStore(Path stateFile, boolean initialize, long initialSequence) throws IOException {
        this.stateFile = stateFile.toAbsolutePath().normalize();
        if (this.stateFile.getFileName() == null || this.stateFile.getParent() == null)
            throw new IllegalArgumentException("State file required");
        this.lockFile = this.stateFile.resolveSibling("." + this.stateFile.getFileName() + ".lock");
        FileVaultStore.checkPath(this.stateFile.getParent(), false);
        if (initialize) {
            synchronized (JVM_LOCK) {
                // A previously initialized store always leaves its lock marker behind.
                // Refuse new provisioning if even that marker already exists.
                if (Files.exists(this.stateFile, NOFOLLOW)) throw new SecurityException("State already exists");
                createPrivateFile(lockFile);
                try (FileChannel channel = openLock(); FileLock ignored = channel.lock()) {
                    if (Files.exists(this.stateFile, NOFOLLOW)) throw new SecurityException("State already exists");
                    persist(new Snapshot(initialSequence, Set.of()), false);
                }
                // On failed provisioning retain the marker. Administrative recovery is explicit.
            }
        } else {
            snapshot(); // Missing or corrupt state fails closed, including missing lock marker.
        }
    }

    public Snapshot snapshot() throws IOException {
        return locked(current -> current);
    }

    public long currentSequence() throws IOException { return snapshot().sequence(); }

    public Set<String> revokedKeys() throws IOException { return snapshot().revokedKeys(); }

    public void advanceSequence(long newSequence) throws IOException {
        locked(current -> {
            if (newSequence <= current.sequence())
                throw new SecurityException("Anti-rollback violation: sequence must increase");
            Snapshot next = new Snapshot(newSequence, current.revokedKeys());
            persist(next, true);
            return next;
        });
    }

    public void revokeKey(String keyId) throws IOException {
        if (!validKey(keyId)) throw new IllegalArgumentException("Invalid keyId");
        locked(current -> {
            Set<String> keys = new HashSet<>(current.revokedKeys());
            if (keys.add(keyId)) persist(new Snapshot(current.sequence(), keys), true);
            return current;
        });
    }

    @FunctionalInterface
    private interface Operation { Snapshot apply(Snapshot current) throws IOException; }

    private Snapshot locked(Operation operation) throws IOException {
        synchronized (JVM_LOCK) {
            FileVaultStore.checkPath(stateFile.getParent(), false);
            try (FileChannel channel = openLock(); FileLock ignored = channel.lock()) {
                FileVaultStore.requirePrivateRegular(stateFile);
                return operation.apply(readSnapshot(stateFile));
            }
        }
    }

    private FileChannel openLock() throws IOException {
        FileVaultStore.requirePrivateRegular(lockFile);
        return FileChannel.open(lockFile, StandardOpenOption.WRITE, NOFOLLOW);
    }

    /** Strict read-only snapshot of an externally provisioned atomic file; no lock/state changes. */
    public static Snapshot readSnapshot(Path file) throws IOException {
        if (!Files.isRegularFile(file, NOFOLLOW) || Files.size(file) > MAX_BYTES)
            throw new SecurityException("Missing or unsafe anti-rollback state");
        try (InputStream in = Files.newInputStream(file, NOFOLLOW)) {
            return parse(in.readNBytes(MAX_BYTES + 1));
        }
    }

    private static Snapshot parse(byte[] raw) throws IOException {
        if (raw.length == 0 || raw.length > MAX_BYTES) throw new IOException("Invalid state length");
        for (byte b : raw) if (b < 0 || (b < 32 && b != '\n' && b != '\r') || b == 127)
            throw new IOException("State must be ASCII");
        String input = new String(raw, StandardCharsets.US_ASCII).replace("\r\n", "\n");
        if (input.endsWith("\n")) input = input.substring(0, input.length() - 1);
        Long seq = null;
        Set<String> keys = new HashSet<>();
        try {
            for (String line : input.split("\n", -1)) {
                if (line.startsWith("seq=") && seq == null && line.substring(4).matches("0|[1-9][0-9]{0,18}"))
                    seq = Long.parseLong(line.substring(4));
                else if (line.startsWith("revoked=") && validKey(line.substring(8)) && keys.add(line.substring(8))) {
                    // Exactly one entry per revoked key.
                } else throw new IOException("Malformed anti-rollback state");
            }
        } catch (NumberFormatException e) { throw new IOException("Invalid state sequence", e); }
        if (seq == null) throw new IOException("Missing state sequence");
        return new Snapshot(seq, keys);
    }

    private static boolean validKey(String key) { return key != null && key.matches("[A-Za-z0-9_.-]{1,64}"); }

    private static void createPrivateFile(Path file) throws IOException {
        try {
            Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        } catch (UnsupportedOperationException e) {
            Files.createFile(file);
        }
        FileVaultStore.restrictOwnerOnly(file);
    }

    private void persist(Snapshot next, boolean replace) throws IOException {
        StringBuilder text = new StringBuilder("seq=").append(next.sequence()).append('\n');
        for (String key : new TreeSet<>(next.revokedKeys())) text.append("revoked=").append(key).append('\n');
        byte[] bytes = text.toString().getBytes(StandardCharsets.US_ASCII);
        if (bytes.length > MAX_BYTES) throw new IOException("Anti-rollback state limit exceeded");
        Path tmp = null;
        try {
            try {
                tmp = Files.createTempFile(stateFile.getParent(), ".openveyra-update-", ".tmp",
                        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            } catch (UnsupportedOperationException e) {
                tmp = Files.createTempFile(stateFile.getParent(), ".openveyra-update-", ".tmp");
            }
            FileVaultStore.restrictOwnerOnly(tmp);
            try (FileChannel channel = FileChannel.open(tmp, StandardOpenOption.WRITE, NOFOLLOW)) {
                ByteBuffer buffer = ByteBuffer.wrap(bytes);
                while (buffer.hasRemaining()) channel.write(buffer);
                channel.force(true);
            }
            if (replace) {
                FileVaultStore.requirePrivateRegular(stateFile);
                Files.move(tmp, stateFile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } else {
                if (Files.exists(stateFile, NOFOLLOW)) throw new SecurityException("State already exists");
                // Initialization is create-only, serialized by the permanent exclusive lock marker.
                Files.move(tmp, stateFile, StandardCopyOption.ATOMIC_MOVE);
            }
            // No non-atomic fallback. Full power-loss durability depends on the filesystem.
        } finally {
            if (tmp != null) Files.deleteIfExists(tmp);
        }
    }
}
