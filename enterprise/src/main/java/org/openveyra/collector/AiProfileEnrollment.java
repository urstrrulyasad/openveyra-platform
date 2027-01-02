package org.openveyra.collector;

import org.openveyra.ai.AiProfileStore;
import org.openveyra.ai.ProviderCatalog;
import org.openveyra.security.AuditLedger;
import org.openveyra.security.RecoveryManager;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Arrays;

/** Create-only loopback AI enrollment. Never updates an existing provider directory. */
final class AiProfileEnrollment {
    private AiProfileEnrollment() {}

    static void validate(Path profiles, String provider, String model) throws IOException {
        var spec = ProviderCatalog.get(provider);
        // The fixed Studio preview is a placeholder, never an actual model.
        if (!spec.localOnly() || "LOCAL_MODEL_NAME".equals(model))
            throw new SecurityException("Loopback provider and explicit model required");
        AiProfileStore.config(spec.id(), model);
        var status = new AiProfileStore(profiles).directoryStatus(spec.id());
        if (status.state() != AiProfileStore.State.ABSENT
                || status.directoryState() != AiProfileStore.DirectoryState.MISSING)
            throw new SecurityException("A wholly missing profile directory is required");
    }

    static void create(Path profiles, String provider, String model, char[] passphrase, AuditLedger audit)
            throws IOException {
        Path active = profiles.toAbsolutePath().normalize();
        String id = ProviderCatalog.get(provider).id();
        // Recheck after interactive inputs, then serialize with cooperating
        // configuration, restore and key rewrap writers.
        validate(active,id,model);
        AiProfileStore.writerLock(active,id).exclusive(session -> {
            validate(active,id,model);
            Path stage = RecoveryManager.createPrivateWorkspace(active);
            try {
                var staged = new AiProfileStore(stage);
                // This is a private, freshly created stage, not the actual
                // provider directory. Never write plaintext profile files.
                staged.configure(id,model,passphrase,null,audit);
                Path source = stage.resolve(id);
                byte[] key = AiProfileBackup.readProtected(source.resolve("master.key"),AiProfileBackup.MAX_KEY);
                byte[] vault = AiProfileBackup.readProtected(source.resolve("profile.vault"),AiProfileBackup.MAX_VAULT);
                var authenticated = staged.unlock(id,passphrase,audit);
                if (!model.equals(authenticated.config().model())
                        || !Arrays.equals(key,AiProfileBackup.readProtected(source.resolve("master.key"),AiProfileBackup.MAX_KEY))
                        || !Arrays.equals(vault,AiProfileBackup.readProtected(source.resolve("profile.vault"),AiProfileBackup.MAX_VAULT)))
                    throw new SecurityException("Staged encrypted profile changed");
                Path publish = RecoveryManager.createPrivateWorkspace(active);
                try {
                    AiProfileBackup.writeProtected(publish.resolve("master.key"),key);
                    AiProfileBackup.writeProtected(publish.resolve("profile.vault"),vault);
                    if (!Arrays.equals(key,AiProfileBackup.readProtected(publish.resolve("master.key"),AiProfileBackup.MAX_KEY))
                            || !Arrays.equals(vault,AiProfileBackup.readProtected(publish.resolve("profile.vault"),AiProfileBackup.MAX_VAULT)))
                        throw new SecurityException("Staged encrypted profile changed");
                    validate(active,id,model);
                    RecoveryManager.publishNewDirectory(publish,active.resolve(id));
                } finally {
                    AiProfileBackup.deleteWorkspace(publish);
                }
                return null;
            } catch (IOException | RuntimeException refused) {
                throw refused;
            } catch (Exception refused) {
                throw new IOException("New encrypted profile creation refused",refused);
            } finally {
                AiProfileBackup.deleteWorkspace(stage);
            }
        });
    }
}
