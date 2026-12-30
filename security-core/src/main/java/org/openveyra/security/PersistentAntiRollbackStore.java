package org.openveyra.security;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * Atomic file-backed anti-rollback sequence and signing-key revocation store for UpdateVerifier.
 * Ensures downgrades and revoked keys cannot be bypassed across process restarts.
 */
public final class PersistentAntiRollbackStore {
    private final Path stateFile;
    private long sequence;
    private final Set<String> revokedKeys = new HashSet<>();

    public PersistentAntiRollbackStore(Path stateFile) throws IOException {
        this.stateFile = stateFile;
        if (Files.isRegularFile(stateFile)) {
            for (String line : Files.readAllLines(stateFile, StandardCharsets.UTF_8)) {
                if (line.startsWith("seq=")) {
                    sequence = Long.parseLong(line.substring(4).trim());
                } else if (line.startsWith("revoked=")) {
                    String key = line.substring(8).trim();
                    if (!key.isEmpty()) revokedKeys.add(key);
                }
            }
        }
    }

    public synchronized long currentSequence() {
        return sequence;
    }

    public synchronized Set<String> revokedKeys() {
        return Collections.unmodifiableSet(new HashSet<>(revokedKeys));
    }

    public synchronized void advanceSequence(long newSequence) throws IOException {
        if (newSequence <= sequence) {
            throw new SecurityException("Anti-rollback violation: attempted sequence " + newSequence + " <= " + sequence);
        }
        sequence = newSequence;
        persist();
    }

    public synchronized void revokeKey(String keyId) throws IOException {
        if (keyId == null || !keyId.matches("[a-zA-Z0-9_.-]{1,64}")) {
            throw new IllegalArgumentException("Invalid keyId");
        }
        revokedKeys.add(keyId);
        persist();
    }

    private void persist() throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("seq=").append(sequence).append('\n');
        for (String k : revokedKeys) {
            sb.append("revoked=").append(k).append('\n');
        }
        Path parent = stateFile.toAbsolutePath().getParent();
        if (parent != null) Files.createDirectories(parent);
        Path tmp = stateFile.resolveSibling("." + stateFile.getFileName() + ".tmp");
        Files.writeString(tmp, sb.toString(), StandardCharsets.UTF_8);
        try {
            Files.move(tmp, stateFile, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(tmp, stateFile, StandardCopyOption.REPLACE_EXISTING);
        }
    }
}
