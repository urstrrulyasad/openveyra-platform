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
import java.security.PublicKey;
import java.time.Clock;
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
                if (!Files.notExists(this.stateFile, NOFOLLOW) || !Files.notExists(pendingFile(), NOFOLLOW))
                    throw new SecurityException("State or recovery marker already exists");
                createPrivateFile(lockFile);
                try (FileChannel channel = openLock(); FileLock ignored = channel.lock()) {
                    if (!Files.notExists(this.stateFile, NOFOLLOW) || !Files.notExists(pendingFile(), NOFOLLOW))
                        throw new SecurityException("State or recovery marker already exists");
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

    /** Trusted local package adapter only; never accept callbacks from agents or network requests. */
    public interface OfflineInstaller {
        void preflight() throws IOException;
        boolean applyAndCheck() throws IOException;
        boolean restoreAndCheck() throws IOException;

        /** Optional stronger evidence for a native adapter that may replace an
         * observed candidate during interrupted recovery. The callback runs
         * under the original protected lock, checking the exact pending intent. */
        default boolean restoreAndCheck(RecoveryCandidateCheck candidateCheck) throws IOException {
            return restoreAndCheck();
        }
        /** Distinguish rollback inside this invocation from later recovery.
         * Only the store knows which transition established this scope. */
        default boolean restoreAndCheck(RecoveryCandidateCheck candidateCheck, boolean interruptedRecovery)
                throws IOException {
            return restoreAndCheck(candidateCheck);
        }
        boolean committedVersionPresent() throws IOException;
    }

    @FunctionalInterface public interface RecoveryCandidateCheck { void verify() throws IOException; }

    public record SignedPackage(UpdateVerifier.Manifest manifest, Path payload) {}
    public enum Outcome { COMMITTED, RESTORED }

    /** Read-only readiness check. No package-manager calls, receipt or reusable authorization. */
    public void verifySignedPair(SignedPackage candidate, SignedPackage previous,
                                 PublicKey key, Clock clock) throws IOException {
        locked(current -> {
            var prior = previous.manifest();
            var next = candidate.manifest();
            if (!Files.notExists(pendingFile(), NOFOLLOW) || prior.versionSequence() < 1
                    || prior.versionSequence() != current.sequence()
                    || next.versionSequence() <= prior.versionSequence()
                    || !prior.keyId().equals(next.keyId()))
                throw new SecurityException("Invalid or pending upgrade pair");
            requireSigned(previous, key, current.revokedKeys(), clock);
            requireSigned(candidate, key, current.revokedKeys(), clock);
            // The first manifest may have expired while hashing the second package.
            var now = clock.instant();
            if (!now.isBefore(prior.expiresAt()) || !now.isBefore(next.expiresAt()))
                throw new SecurityException("Expired upgrade pair");
            return null;
        });
    }

    /**
     * Serialize revalidation, native replacement, health check and floor publication.
     * A durable intent marker survives abrupt termination. With an unchanged floor
     * recovery restores only the exact prior package. After commit it can only
     * confirm the newer installation, never install the prior package.
     */
    public Outcome installSignedPair(SignedPackage candidate, SignedPackage previous,
            PublicKey key, Clock clock, OfflineInstaller installer, boolean recover) throws IOException {
        return locked(current -> {
            var next = candidate.manifest();
            var prior = previous.manifest();
            if (prior.versionSequence() < 1 || next.versionSequence() <= prior.versionSequence()
                    || !prior.keyId().equals(next.keyId()))
                throw new SecurityException("Invalid signed upgrade pair");
            Path pending = pendingFile();
            byte[] intent = signedIntent(prior, next, key, "NATIVE_V2");
            if (recover) {
                if (!java.util.Arrays.equals(FileVaultStore.readPrivateBounded(pending, 4096), intent))
                    throw new SecurityException("Different interrupted update");
            } else if (!Files.notExists(pending, NOFOLLOW)) {
                throw new SecurityException("Unresolved update, recovery required");
            }
            if (recover && current.sequence() == next.versionSequence()) {
                requireSigned(candidate, key, current.revokedKeys(), clock);
                if (!installer.committedVersionPresent()) throw new IOException("Committed installation needs repair");
                requireSigned(candidate, key, current.revokedKeys(), clock);
                requireIntent(pending, intent);
                Files.delete(pending);
                return Outcome.COMMITTED;
            }
            if (current.sequence() != prior.versionSequence())
                throw new SecurityException("Previous package must match installed sequence");
            requireSigned(previous, key, current.revokedKeys(), clock);
            if (!recover) {
                requireSigned(candidate, key, current.revokedKeys(), clock);
                installer.preflight();
                // Metadata and installed-state probes can take time. Do not
                // authorize native execution using earlier payload digests.
                requireSigned(previous, key, current.revokedKeys(), clock);
                requireSigned(candidate, key, current.revokedKeys(), clock);
                if (!clock.instant().isBefore(next.expiresAt()) || !clock.instant().isBefore(prior.expiresAt()))
                    throw new SecurityException("Expired upgrade pair");
                FileVaultStore.writePrivateAtomic(pending, intent, false);
                // Do not race an indeterminate/aborted package process with a second installer.
                // An IOException leaves the marker for explicit recovery.
                if (installer.applyAndCheck() && clock.instant().isBefore(next.expiresAt())) {
                    // An uncertain or changed retained pair must not advance
                    // the floor. Keep the original journal for operator recovery.
                    requireSigned(previous, key, current.revokedKeys(), clock);
                    requireSigned(candidate, key, current.revokedKeys(), clock);
                    requireIntent(pending, intent);
                    if (!clock.instant().isBefore(next.expiresAt()) || !clock.instant().isBefore(prior.expiresAt()))
                        throw new SecurityException("Expired upgrade pair");
                    persist(new Snapshot(next.versionSequence(), current.revokedKeys()), true);
                    Files.delete(pending);
                    return Outcome.COMMITTED;
                }
                requireSigned(previous, key, current.revokedKeys(), clock);
            }
            requireIntent(pending, intent);
            Thread owner = Thread.currentThread();
            boolean[] active = {true};
            try {
                if (!installer.restoreAndCheck(() -> {
                    if (Thread.currentThread() != owner || !active[0])
                        throw new SecurityException("Recovery verification scope closed");
                    requireSigned(previous, key, current.revokedKeys(), clock);
                    requireSigned(candidate, key, current.revokedKeys(), clock);
                    var now = clock.instant();
                    if (!now.isBefore(prior.expiresAt()) || !now.isBefore(next.expiresAt()))
                        throw new SecurityException("Expired recovery pair");
                    requireIntent(pending, intent);
                }, recover)) throw new IOException("Previous package recovery failed");
            } finally {
                active[0] = false;
            }
            // Preserve the prior-only recovery contract; the candidate may
            // be missing or unusable. Confirm only the verified prior bytes.
            requireSigned(previous, key, current.revokedKeys(), clock);
            requireIntent(pending, intent);
            Files.delete(pending);
            return Outcome.RESTORED;
        });
    }

    // Both protocols bind the exact canonical signed statements and the
    // independently provisioned verification key. The protocol tag separates
    // native package transactions from operator-managed EXE maintenance.
    private static byte[] signedIntent(UpdateVerifier.Manifest prior, UpdateVerifier.Manifest next,
                                       PublicKey key, String protocol) {
        return (prior.versionSequence() + ":" + fingerprint(prior.canonicalBytes()) + "\n"
                + next.versionSequence() + ":" + fingerprint(next.canonicalBytes()) + "\n"
                + next.keyId() + "\n" + protocol + ":" + fingerprint(key.getEncoded()) + "\n")
                .getBytes(StandardCharsets.US_ASCII);
    }

    public enum NativeRecoveryStep { CONFIRM_PREVIOUS, REINSTALL_PREVIOUS, CONFIRM_COMMITTED }
    @FunctionalInterface public interface NativeRecoveryProbe {
        NativeRecoveryStep inspect(RecoveryPhase phase) throws IOException;
    }

    /** Read-only snapshot of a pending native package operation. Trusted, non-mutating probe only.
     * Both signed payloads are mandatory here; actual recovery keeps its existing contract. */
    public NativeRecoveryStep inspectNativeRecovery(SignedPackage candidate, SignedPackage previous,
            PublicKey key, Clock clock, NativeRecoveryProbe probe) throws IOException {
        java.util.Objects.requireNonNull(probe);
        return locked(current -> {
            var prior = previous.manifest();
            var next = candidate.manifest();
            if (prior.versionSequence() < 1 || next.versionSequence() <= prior.versionSequence()
                    || !prior.keyId().equals(next.keyId()))
                throw new SecurityException("Invalid signed upgrade pair");
            RecoveryPhase phase;
            if (current.sequence() == prior.versionSequence()) phase = RecoveryPhase.RESTORE_PREVIOUS;
            else if (current.sequence() == next.versionSequence()) phase = RecoveryPhase.CHECK_COMMITTED;
            else throw new SecurityException("Unexpected installed sequence");
            byte[] intent = signedIntent(prior, next, key, "NATIVE_V2");
            Path pending = pendingFile();
            requireIntent(pending,intent);
            requireSigned(previous,key,current.revokedKeys(),clock);
            requireSigned(candidate,key,current.revokedKeys(),clock);
            var step = probe.inspect(phase);
            if (step == null || (phase == RecoveryPhase.CHECK_COMMITTED) != (step == NativeRecoveryStep.CONFIRM_COMMITTED))
                throw new SecurityException("Inconsistent native recovery evidence");
            requireSigned(previous,key,current.revokedKeys(),clock);
            requireSigned(candidate,key,current.revokedKeys(),clock);
            var now = clock.instant();
            if (!now.isBefore(prior.expiresAt()) || !now.isBefore(next.expiresAt()))
                throw new SecurityException("Expired upgrade evidence");
            requireIntent(pending,intent);
            return step;
        });
    }

    /** Separate protocol for a trusted, external Windows bundle operation.
     * No installer runs under this API. The checker must refuse a mismatch,
     * never perform changes, and must not call back into the store. */
    public enum BundleStep { PREPARE, CONFIRM_CANDIDATE, CONFIRM_PREVIOUS }
    @FunctionalInterface public interface BundleCheck { void verify() throws IOException; }

    public void recordBundleStep(SignedPackage candidate, SignedPackage previous,
            PublicKey key, Clock clock, BundleStep step, BundleCheck check) throws IOException {
        java.util.Objects.requireNonNull(step);
        java.util.Objects.requireNonNull(check);
        bundleTransaction(candidate, previous, key, clock, java.util.Optional.of(step),
                () -> { check.verify(); return step; });
    }

    @FunctionalInterface public interface BundleProbe { BundleStep inspect() throws IOException; }

    /** Read-only inspection of a matching pending EXE transaction. The probe must check
     * installed identity without changing the system or calling back into this store. */
    public BundleStep inspectBundle(SignedPackage candidate, SignedPackage previous, PublicKey key,
                                    Clock clock, BundleProbe probe) throws IOException {
        return bundleTransaction(candidate, previous, key, clock, java.util.Optional.empty(), probe);
    }

    private BundleStep bundleTransaction(SignedPackage candidate, SignedPackage previous, PublicKey key,
            Clock clock, java.util.Optional<BundleStep> requestedWrite, BundleProbe check)
            throws IOException {
        return locked(current -> {
            var prior = previous.manifest();
            var next = candidate.manifest();
            boolean starting = requestedWrite.filter(step -> step == BundleStep.PREPARE).isPresent();
            boolean mayConfirmCandidate = requestedWrite.orElse(BundleStep.CONFIRM_CANDIDATE) == BundleStep.CONFIRM_CANDIDATE;
            boolean alreadyCommitted = current.sequence() == next.versionSequence();
            if (prior.versionSequence() <= 0 || next.versionSequence() <= prior.versionSequence()
                    || !validKey(prior.keyId()) || !prior.keyId().equals(next.keyId())
                    || (current.sequence() != prior.versionSequence() && !(mayConfirmCandidate && alreadyCommitted)))
                throw new SecurityException("Bundle sequence or key mismatch");
            Path pending = pendingFile();
            if (starting && !Files.notExists(pending, NOFOLLOW))
                throw new SecurityException("Unresolved transaction");
            requireSigned(previous, key, current.revokedKeys(), clock);
            requireSigned(candidate, key, current.revokedKeys(), clock);
            byte[] intent = signedIntent(prior, next, key, "BURN_V1");
            if (!starting) requireIntent(pending,intent);
            BundleStep result = check.inspect();
            if (result == null || starting != (result == BundleStep.PREPARE)
                    || (alreadyCommitted && result != BundleStep.CONFIRM_CANDIDATE))
                throw new SecurityException("Inconsistent bundle observation");
            // A large package inspection may outlive a signature or encounter
            // changed files. Do not advance or remove the marker on uncertainty.
            requireSigned(previous, key, current.revokedKeys(), clock);
            requireSigned(candidate, key, current.revokedKeys(), clock);
            var now = clock.instant();
            if (!now.isBefore(prior.expiresAt()) || !now.isBefore(next.expiresAt()))
                throw new SecurityException("Expired bundle evidence");
            if (starting) {
                FileVaultStore.writePrivateAtomic(pending, intent, false);
            } else {
                requireIntent(pending,intent);
                if (requestedWrite.isEmpty()) return result;
                if (result == BundleStep.CONFIRM_CANDIDATE && !alreadyCommitted)
                    persist(new Snapshot(next.versionSequence(), current.revokedKeys()), true);
                // After a crash here only the same candidate may be confirmed.
                Files.delete(pending);
            }
            return result;
        });
    }

    private static void requireIntent(Path pending, byte[] expected) throws IOException {
        if (!java.util.Arrays.equals(FileVaultStore.readPrivateBounded(pending,4096), expected))
            throw new SecurityException("Different or malformed transaction");
    }

    private static String fingerprint(byte[] bytes) {
        try {
            return java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new AssertionError(impossible);
        }
    }

    private Path pendingFile() {
        return stateFile.resolveSibling("." + stateFile.getFileName() + ".pending");
    }

    public boolean recoveryRequired() throws IOException {
        return locked(current -> !Files.notExists(pendingFile(), NOFOLLOW));
    }

    public enum RecoveryPhase { CLEAR, RESTORE_PREVIOUS, CHECK_COMMITTED, BUNDLE_PENDING, BUNDLE_COMMITTED, LEGACY_NATIVE, MANUAL_REVIEW }
    public record RecoveryStatus(long installedSequence, RecoveryPhase phase) {}

    /** Only report what the protected state implies. Never trust journal contents as authorization. */
    public RecoveryStatus recoveryStatus() throws IOException {
        return locked(current -> {
            Path marker = pendingFile();
            if (Files.notExists(marker, NOFOLLOW))
                return new RecoveryStatus(current.sequence(), RecoveryPhase.CLEAR);
            try {
                String[] lines = new String(FileVaultStore.readPrivateBounded(marker, 4096),
                        StandardCharsets.US_ASCII).split("\n", -1);
                boolean bundle = lines.length == 5 && lines[4].isEmpty() && lines[3].matches("BURN_V1:[0-9a-f]{64}");
                boolean nativePair = lines.length == 5 && lines[4].isEmpty() && lines[3].matches("NATIVE_V2:[0-9a-f]{64}");
                boolean legacyNative = lines.length == 4 && lines[3].isEmpty();
                if ((nativePair || bundle || legacyNative) && validKey(lines[2])
                        && !current.revokedKeys().contains(lines[2])
                        && lines[0].matches("[1-9][0-9]{0,18}:[0-9a-fA-F]{64}")
                        && lines[1].matches("[1-9][0-9]{0,18}:[0-9a-fA-F]{64}")) {
                    long old = Long.parseLong(lines[0].substring(0, lines[0].indexOf(':')));
                    long next = Long.parseLong(lines[1].substring(0, lines[1].indexOf(':')));
                    if (legacyNative && old < next && (current.sequence() == old || current.sequence() == next))
                        return new RecoveryStatus(current.sequence(), RecoveryPhase.LEGACY_NATIVE);
                    if (old < next && current.sequence() == old)
                        return new RecoveryStatus(current.sequence(), bundle ? RecoveryPhase.BUNDLE_PENDING : RecoveryPhase.RESTORE_PREVIOUS);
                    if (old < next && current.sequence() == next)
                        return new RecoveryStatus(current.sequence(), bundle ? RecoveryPhase.BUNDLE_COMMITTED : RecoveryPhase.CHECK_COMMITTED);
                }
            } catch (IOException | IllegalArgumentException | SecurityException unsafe) {
                // Never claim clear or echo untrusted file contents when evidence is unreadable.
            }
            return new RecoveryStatus(current.sequence(), RecoveryPhase.MANUAL_REVIEW);
        });
    }

    private static void requireSigned(SignedPackage item, PublicKey key, Set<String> revoked, Clock clock)
            throws IOException {
        FileVaultStore.checkPath(item.payload().toAbsolutePath().getParent(), false);
        FileVaultStore.requirePrivateRegular(item.payload());
        var manifest = item.manifest();
        var evidence = new UpdateVerifier(key, revoked).verifyFile(manifest, item.payload(),
                manifest.versionSequence() - 1, clock.instant());
        if (!evidence.valid() || !clock.instant().isBefore(manifest.expiresAt()))
            throw new SecurityException("Signed package verification refused");
    }

    public void advanceSequence(long newSequence) throws IOException {
        locked(current -> {
            if (!Files.notExists(pendingFile(), NOFOLLOW)) throw new SecurityException("Recovery required");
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

    /**
     * Verify against the live protected floor and revocations under the same stable
     * OS lock used by writers. A verified result is local evidence, not installation.
     */
    public UpdateVerifier.VerificationResult verifySignedPayload(UpdateVerifier.Manifest manifest, PublicKey key,
            Path payload, Clock clock) throws IOException {
        return locked(current -> verifyAtCurrentState(current, manifest, key, payload, clock));
    }

    /**
     * The trusted CLI supplies a fresh private staging directory containing the exact
     * candidate bytes. Serialize final verification and create-only publication with
     * floor advancement/revocation. Neither operation advances the floor.
     */
    public UpdateVerifier.VerificationResult publishSignedStage(UpdateVerifier.Manifest manifest, PublicKey key,
            Path workspace, Path destination, Clock clock) throws IOException {
        return locked(current -> {
            Path payload = workspace.resolve("payload.bin");
            FileVaultStore.requirePrivateRegular(payload);
            FileVaultStore.requirePrivateRegular(workspace.resolve("manifest.txt"));
            var result = verifyAtCurrentState(current, manifest, key, payload, clock);
            if (result.valid()) RecoveryManager.publishNewDirectory(workspace, destination);
            return result;
        });
    }

    private static UpdateVerifier.VerificationResult verifyAtCurrentState(Snapshot current,
            UpdateVerifier.Manifest manifest, PublicKey key, Path payload, Clock clock) {
        var verified = new UpdateVerifier(key, current.revokedKeys()).verifyFile(manifest, payload, current.sequence(), clock.instant());
        // An expensive file hash must not allow an expired manifest to be published.
        if (verified.valid() && !clock.instant().isBefore(manifest.expiresAt()))
            return new UpdateVerifier.VerificationResult(false, "manifest expired during verification");
        return verified;
    }

    @FunctionalInterface
    private interface Operation<T> { T apply(Snapshot current) throws IOException; }

    private <T> T locked(Operation<T> operation) throws IOException {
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
