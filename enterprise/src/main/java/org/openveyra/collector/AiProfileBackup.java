package org.openveyra.collector;

import org.openveyra.ai.AiProfileStore;
import org.openveyra.security.AuditLedger;
import org.openveyra.security.FileVaultStore;
import org.openveyra.security.RecoveryManager;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.Comparator;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

/** Create-only encrypted backup, verified from the staged pair; does not change the active profile. */
final class AiProfileBackup {
    static final int MAX_KEY = 4096, MAX_VAULT = 1_048_576;

    private AiProfileBackup() {}

    static void validate(Path profiles, String provider, Path destination) throws IOException {
        Path active = profiles.toAbsolutePath().normalize();
        if (!destination.isAbsolute() || !destination.equals(destination.normalize()) || destination.getParent() == null
                || destination.startsWith(active) || active.startsWith(destination)
                || !Files.notExists(destination, NOFOLLOW_LINKS)
                || !Files.isDirectory(destination.getParent(), NOFOLLOW_LINKS))
            throw new SecurityException("Separate new backup root required");
        requireIdle(active,provider);
        Path parent = destination.getParent();
        Path physicalParent = parent.toRealPath();
        if (!physicalParent.equals(parent.toRealPath(NOFOLLOW_LINKS)))
            throw new SecurityException("Physical backup parent required");
        Path actual = physicalParent.resolve(destination.getFileName());
        Path actualActive = active.toRealPath();
        Path actualProvider = active.resolve(provider).toRealPath();
        if (!actualProvider.equals(actualActive.resolve(provider))
                || actual.startsWith(actualActive) || actualActive.startsWith(actual))
            throw new SecurityException("Separate physical backup root required");
    }

    static void validateSource(Path profiles, Path root, String provider) throws IOException {
        Path active = profiles.toAbsolutePath().normalize();
        if (!root.isAbsolute() || !root.equals(root.normalize())
                || root.startsWith(active) || active.startsWith(root))
            throw new SecurityException("Separate absolute backup root required");
        // Reuse the existing strict protected-file checks (including symlink,
        // hardlink and file permission checks), never create paths or locks.
        if (new AiProfileStore(root).status(provider) != AiProfileStore.State.PRESENT_UNVERIFIED
                || org.openveyra.security.FileVaultStore.privateFilePresent(root.resolve(provider).resolve("master.key.creating")))
            throw new SecurityException("Complete idle backup required");
        Path actual = root.toRealPath();
        Path actualProvider = root.resolve(provider).toRealPath();
        if (!actualProvider.equals(actual.resolve(provider)))
            throw new SecurityException("Backup provider directory must not be redirected");
        // Reject an alias of the live profile root as well.
        if (Files.exists(active, NOFOLLOW_LINKS)) {
            Path live = active.toRealPath();
            if (actual.startsWith(live) || live.startsWith(actual))
                throw new SecurityException("Separate backup root required");
            var liveProvider = live.resolve(provider);
            if (Files.exists(liveProvider, NOFOLLOW_LINKS)
                    && Files.isSameFile(actualProvider, liveProvider))
                throw new SecurityException("Separate provider backup required");
        }
    }

    static void requireIdle(Path root, String provider) throws IOException {
        if (new AiProfileStore(root).status(provider) != AiProfileStore.State.PRESENT_UNVERIFIED
                || FileVaultStore.privateFilePresent(root.resolve(provider).resolve("master.key.creating")))
            throw new SecurityException("Complete idle profile required");
    }

    static void create(Path profiles, String provider, String host, Path destination,
                       char[] passphrase, AuditLedger audit) throws Exception {
        validate(profiles,provider,destination);
        Path active = profiles.toAbsolutePath().normalize(), original = active.resolve(provider);
        Path originalKey = original.resolve("master.key"), originalVault = original.resolve("profile.vault");
        byte[] key = readProtected(originalKey,MAX_KEY), vault = readProtected(originalVault,MAX_VAULT);
        Path stage = RecoveryManager.createPrivateWorkspace(destination.getParent());
        try {
            Path directory = stage.resolve(provider);
            try {
                Files.createDirectory(directory,PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
            } catch (UnsupportedOperationException windows) {
                Files.createDirectory(directory); // owner-only ACL inherited from private parent
            }
            writeProtected(directory.resolve("master.key"),key);
            writeProtected(directory.resolve("profile.vault"),vault);
            // Authenticate the exact pair being published, not a separate
            // read of potentially changed active files. Also validates binding.
            new AiProfileStore(stage).unlock(provider,host,passphrase,audit);
            validate(profiles,provider,destination);
            if (!Arrays.equals(key,readProtected(originalKey,MAX_KEY))
                    || !Arrays.equals(vault,readProtected(originalVault,MAX_VAULT)))
                throw new SecurityException("Profile changed during backup");
            requireIdle(active,provider);
            RecoveryManager.publishNewDirectory(stage,destination);
        } finally {
            deleteWorkspace(stage);
        }
    }

    static void deleteWorkspace(Path stage) throws IOException {
        if (Files.exists(stage,NOFOLLOW_LINKS)) {
            try (var entries = Files.walk(stage)) {
                for (Path entry : entries.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(entry);
            }
        }
    }

    static byte[] readProtected(Path file, int maximum) throws IOException {
        if (!FileVaultStore.privateFilePresent(file)) throw new SecurityException("Profile unavailable");
        try (var in = Files.newInputStream(file,NOFOLLOW_LINKS)) {
            byte[] result = in.readNBytes(maximum+1);
            if (result.length < 1 || result.length > maximum)
                throw new SecurityException("Invalid profile size");
            return result;
        }
    }

    static void writeProtected(Path file, byte[] ciphertext) throws IOException {
        Files.write(file,ciphertext,StandardOpenOption.CREATE_NEW);
        FileVaultStore.restrictOwnerOnly(file);
    }
}
