package org.openveyra.security;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * Atomic, owner-only local state with a stable exclusive lock. A separate lock
 * inode is never renamed, avoiding the split-lock race when replacing state.
 * The current OS user and administrators are trusted; no cryptographic
 * anti-rollback or protection against same-principal edits is claimed.
 */
public final class PrivateStateFile {
    @FunctionalInterface public interface Work<T> { T apply(Session session) throws IOException; }
    public static final class Busy extends IOException {
        public Busy() { super("Local state is in use"); }
    }
    public final class Session {
        private boolean open = true;
        private Session() {}
        private void check() { if (!open) throw new IllegalStateException("State session closed"); }
        public byte[] read() throws IOException {
            check();
            return Files.exists(file, LinkOption.NOFOLLOW_LINKS)
                    ? FileVaultStore.readPrivateBounded(file, maxBytes) : null;
        }
        public void write(byte[] content) throws IOException {
            check();
            if (content == null || content.length > maxBytes) throw new IllegalArgumentException("State size exceeded");
            FileVaultStore.writePrivateAtomic(file, content, true);
        }
    }

    private final Path file, lock;
    private final int maxBytes;

    public PrivateStateFile(Path file, int maxBytes) {
        if (file == null || maxBytes < 1 || maxBytes > FileVaultStore.MAX_BYTES)
            throw new IllegalArgumentException("Invalid state file");
        this.file = file.toAbsolutePath().normalize();
        this.lock = this.file.resolveSibling(this.file.getFileName() + ".lock");
        this.maxBytes = maxBytes;
    }

    public <T> T exclusive(Work<T> work) throws IOException {
        FileVaultStore.checkPath(file.getParent(), true);
        if (!Files.exists(lock, LinkOption.NOFOLLOW_LINKS)) {
            try {
                try { Files.createFile(lock, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))); }
                catch (UnsupportedOperationException unsupported) { Files.createFile(lock); }
                FileVaultStore.restrictOwnerOnly(lock);
            } catch (FileAlreadyExistsException concurrent) {
                // Another trusted process won first creation. Never change its permissions.
            }
        }
        FileVaultStore.requirePrivateRegular(lock);
        try (FileChannel channel = FileChannel.open(lock, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
            FileLock acquired;
            try { acquired = channel.tryLock(); }
            catch (OverlappingFileLockException e) { throw new Busy(); }
            if (acquired == null) throw new Busy();
            try (FileLock ignored = acquired) {
                Session session = new Session();
                try { return work.apply(session); }
                finally { session.open = false; }
            }
        }
    }
}
