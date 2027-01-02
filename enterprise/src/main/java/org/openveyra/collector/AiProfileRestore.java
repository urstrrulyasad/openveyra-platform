package org.openveyra.collector;

import org.openveyra.ai.AiProfileStore;
import org.openveyra.ai.ProviderCatalog;
import org.openveyra.security.AuditLedger;
import org.openveyra.security.RecoveryManager;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

/** Restore one authenticated encrypted backup into a wholly absent provider directory only. */
final class AiProfileRestore {
    private AiProfileRestore() {}

    static void validate(Path profiles, String provider, Path backup) throws IOException {
        ProviderCatalog.get(provider);
        Path active = profiles.toAbsolutePath().normalize();
        requireMissing(active,provider);
        AiProfileBackup.validateSource(active,backup,provider);
        // Also detect an alias involving an active root that has not been created yet.
        Path ancestor = existingAncestor(active);
        Path actual = ancestor.toRealPath().resolve(ancestor.relativize(active));
        Path backupActual = backup.toRealPath();
        if (actual.startsWith(backupActual) || backupActual.startsWith(actual))
            throw new SecurityException("Separate physical backup required");
    }

    private static Path existingAncestor(Path path) throws IOException {
        Path ancestor = path;
        while (Files.notExists(ancestor,NOFOLLOW_LINKS)) {
            ancestor = ancestor.getParent();
            if (ancestor == null) throw new SecurityException("Physical profile parent required");
        }
        if (!Files.isDirectory(ancestor,NOFOLLOW_LINKS)
                || !ancestor.toRealPath().equals(ancestor.toRealPath(NOFOLLOW_LINKS)))
            throw new SecurityException("Physical profile parent required");
        return ancestor;
    }

    private static void requireMissing(Path active, String provider) throws IOException {
        // An empty directory, configuring marker, incomplete key or any existing
        // entry is not a missing profile. Never repair or remove it implicitly.
        Path target = active.resolve(provider);
        if (!Files.notExists(target,NOFOLLOW_LINKS)
                || new AiProfileStore(active).status(provider) != AiProfileStore.State.ABSENT)
            throw new SecurityException("Restore requires a wholly absent profile directory");
        if (!Files.notExists(active.resolve("." + provider + ".openveyra-publishing"),NOFOLLOW_LINKS))
            throw new SecurityException("Unresolved profile publication");
    }

    static void restore(Path profiles, String provider, String host, Path backup,
                        char[] passphrase, AuditLedger audit) throws Exception {
        validate(profiles,provider,backup);
        Path active = profiles.toAbsolutePath().normalize();
        Path sourceKey = backup.resolve(provider).resolve("master.key");
        Path sourceVault = backup.resolve(provider).resolve("profile.vault");
        byte[] key = AiProfileBackup.readProtected(sourceKey,AiProfileBackup.MAX_KEY);
        byte[] vault = AiProfileBackup.readProtected(sourceVault,AiProfileBackup.MAX_VAULT);
        // Authenticate in a private existing ancestor before creating the active
        // root or taking its stable writer lock. Only ciphertext is staged.
        Path stage = RecoveryManager.createPrivateWorkspace(existingAncestor(active));
        try {
            Path providerStage = stage.resolve(provider);
            try {
                Files.createDirectory(providerStage,PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
            } catch (UnsupportedOperationException windows) {
                Files.createDirectory(providerStage);
            }
            AiProfileBackup.writeProtected(providerStage.resolve("master.key"),key);
            AiProfileBackup.writeProtected(providerStage.resolve("profile.vault"),vault);
            new AiProfileStore(stage).unlock(provider,host,passphrase,audit);
            validate(active,provider,backup);
            AiProfileStore.writerLock(active,provider).exclusive(session -> {
                validate(active,provider,backup);
                Path publish = RecoveryManager.createPrivateWorkspace(active);
                try {
                    AiProfileBackup.writeProtected(publish.resolve("master.key"),key);
                    AiProfileBackup.writeProtected(publish.resolve("profile.vault"),vault);
                    if (!Arrays.equals(key,AiProfileBackup.readProtected(publish.resolve("master.key"),AiProfileBackup.MAX_KEY))
                            || !Arrays.equals(vault,AiProfileBackup.readProtected(publish.resolve("profile.vault"),AiProfileBackup.MAX_VAULT))
                            || !Arrays.equals(key,AiProfileBackup.readProtected(sourceKey,AiProfileBackup.MAX_KEY))
                            || !Arrays.equals(vault,AiProfileBackup.readProtected(sourceVault,AiProfileBackup.MAX_VAULT)))
                        throw new SecurityException("Profile backup changed during restore");
                    validate(active,provider,backup);
                    // Same-parent create-only publication, serialized with all
                    // current configure/restore writers under the stable lock.
                    RecoveryManager.publishNewDirectory(publish,active.resolve(provider));
                    return null;
                } finally {
                    AiProfileBackup.deleteWorkspace(publish);
                }
            });
        } finally {
            AiProfileBackup.deleteWorkspace(stage);
        }
    }
}
