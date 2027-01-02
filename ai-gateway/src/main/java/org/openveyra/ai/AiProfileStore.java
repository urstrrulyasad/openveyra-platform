package org.openveyra.ai;

import org.openveyra.security.AuditLedger;
import org.openveyra.security.FileVaultStore;
import org.openveyra.security.HeadlessKeyFileProtector;
import org.openveyra.security.LocalVault;
import org.openveyra.security.PrivateStateFile;
import java.io.IOException;

import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

/** Per-OS-user encrypted AI profiles. No credential import from args, environment or HTTP UI. */
public final class AiProfileStore {
    private static final String MODEL = "model";
    private static final String KEY = "api-key";
    private final Path root;

    public record Profile(AiGateway.ProviderConfig config, LocalVault vault) {}

    public AiProfileStore(Path root) {
        this.root = root.toAbsolutePath().normalize();
    }

    public enum State { ABSENT, BUSY_OR_INTERRUPTED, INCOMPLETE, PRESENT_UNVERIFIED }

    /** Best-effort snapshot; never use this to authorize a read or remove a lock. */
    public State status(String provider) throws java.io.IOException {
        String id = ProviderCatalog.get(provider).id();
        Path directory = root.resolve(id);
        if (writerPending(id,directory)) return State.BUSY_OR_INTERRUPTED;
        boolean key = FileVaultStore.privateFilePresent(directory.resolve("master.key"));
        boolean vault = FileVaultStore.privateFilePresent(directory.resolve("profile.vault"));
        if (writerPending(id,directory)) return State.BUSY_OR_INTERRUPTED;
        if (key != vault) return State.INCOMPLETE;
        return key ? State.PRESENT_UNVERIFIED : State.ABSENT;
    }

    public enum DirectoryState { MISSING, PRESENT }
    public record DirectoryStatus(State state, DirectoryState directoryState) {}

    /** Redacted, best-effort metadata snapshot. Never an authorization or writer lock. */
    public DirectoryStatus directoryStatus(String provider) throws IOException {
        String id = ProviderCatalog.get(provider).id();
        Path directory = root.resolve(id);
        DirectoryState before = observeDirectory(directory);
        State state = status(id);
        DirectoryState after = observeDirectory(directory);
        if (before != after || (after == DirectoryState.MISSING
                && state != State.ABSENT && state != State.BUSY_OR_INTERRUPTED))
            throw new SecurityException("Uncertain profile directory state");
        return new DirectoryStatus(state, after);
    }

    private static DirectoryState observeDirectory(Path directory) throws IOException {
        // Walk components so absence through a dangling link, non-directory or
        // unreadable ancestor does not become a false wholly-missing report.
        Path current = directory.getRoot();
        for (Path component : directory) {
            current = current.resolve(component);
            java.nio.file.attribute.BasicFileAttributes metadata;
            try {
                metadata = Files.readAttributes(current, java.nio.file.attribute.BasicFileAttributes.class,
                        LinkOption.NOFOLLOW_LINKS);
            } catch (java.nio.file.NoSuchFileException missing) {
                return DirectoryState.MISSING;
            }
            if (!metadata.isDirectory() || metadata.isSymbolicLink()
                    || !current.toRealPath().equals(current.toRealPath(LinkOption.NOFOLLOW_LINKS)))
                throw new SecurityException("Physical profile directory required");
        }
        return DirectoryState.PRESENT;
    }

    /** Both configuration and key creation/rewrap can leave protected
     * interruption markers. Never treat an observed marker as idle or remove it. */
    private boolean writerPending(String provider, Path directory) throws IOException {
        return FileVaultStore.privateFilePresent(directory.resolve("configuring"))
                || FileVaultStore.privateFilePresent(directory.resolve("master.key.creating"))
                || publicationPending(provider);
    }

    private boolean publicationPending(String provider) throws IOException {
        Path marker = root.resolve("." + provider + ".openveyra-publishing");
        if (Files.notExists(marker,LinkOption.NOFOLLOW_LINKS)) return false;
        if (!Files.isRegularFile(marker,LinkOption.NOFOLLOW_LINKS))
            throw new SecurityException("Uncertain profile publication state");
        return true;
    }

    public static AiGateway.ProviderConfig config(String provider, String model) {
        return config(provider, model, null);
    }

    public static AiGateway.ProviderConfig config(String provider, String model, String host) {
        var spec = ProviderCatalog.get(provider);
        if (ResourceEndpoint.required(provider) != (host != null))
            throw new IllegalArgumentException("Check resource host");
        var endpoint = host == null ? spec.defaultEndpoint() : ResourceEndpoint.resolve(provider, host);
        String name = host == null ? KEY : ResourceEndpoint.credential(endpoint, model);
        var config = new AiGateway.ProviderConfig(provider, endpoint, model,
                spec.localOnly(), spec.localOnly() ? null : name, 512);
        AiGateway.validateConfig(config);
        return config;
    }

    public void configure(String provider, String model, char[] passphrase, char[] apiKey, AuditLedger audit) throws Exception {
        configure(provider, model, null, passphrase, apiKey, audit);
    }

    public void configure(String provider, String model, String host, char[] passphrase, char[] apiKey,
                          AuditLedger audit) throws Exception {
        var config = config(provider, model, host);
        if (config.localOnly() ? apiKey != null : !validKey(apiKey))
            throw new IllegalArgumentException("Invalid provider credential");
        writerLock(root,provider).exclusive(session -> {
            try {
                configureLocked(provider,model,passphrase,apiKey,audit,config);
                return null;
            } catch (IOException | RuntimeException e) {
                throw e;
            } catch (Exception e) {
                throw new IOException("Profile configuration refused",e);
            }
        });
    }

    /** Stable per-provider OS lock shared by configuration and create-only restore.
     * The lock file is not a profile or a stale-operation marker; never delete it. */
    public static PrivateStateFile writerLock(Path root, String provider) {
        return new PrivateStateFile(root.resolve("." + ProviderCatalog.get(provider).id() + "-profile-write"),1);
    }

    private void configureLocked(String provider, String model, char[] passphrase, char[] apiKey,
                                 AuditLedger audit, AiGateway.ProviderConfig config) throws Exception {
        if (publicationPending(provider)) throw new SecurityException("Unresolved profile publication");
        Path directory = root.resolve(provider);
        Path keyFile = directory.resolve("master.key");
        Path vaultFile = directory.resolve("profile.vault");
        if (FileVaultStore.privateFilePresent(directory.resolve("configuring"))
                || FileVaultStore.privateFilePresent(directory.resolve("master.key.creating")))
            throw new SecurityException("Profile writer already pending");
        if (Files.exists(vaultFile, LinkOption.NOFOLLOW_LINKS) && !Files.exists(keyFile, LinkOption.NOFOLLOW_LINKS))
            throw new SecurityException("Profile master key unavailable");
        try (var protector = new HeadlessKeyFileProtector(keyFile, passphrase)) {
            var masterKey = protector.unlockOrCreate(true);
            Path marker = directory.resolve("configuring");
            Files.createFile(marker); // exclusive writer, never overwrite another process's marker
            try {
                FileVaultStore.restrictOwnerOnly(marker);
                FileVaultStore store = new FileVaultStore(vaultFile);
                LocalVault vault = Files.exists(vaultFile, LinkOption.NOFOLLOW_LINKS)
                        ? verifiedVault(store, masterKey, provider, audit) : new LocalVault(masterKey, audit);
                vault.putScoped(provider, MODEL, model.toCharArray());
                Map<String, String> envelopes = new LinkedHashMap<>();
                envelopes.put(provider + "/" + MODEL, vault.exportScopedSealed(provider, MODEL));
                if (!config.localOnly()) {
                    String field = config.vaultSecretName();
                    vault.putScoped(provider, field, apiKey);
                    envelopes.put(provider + "/" + field, vault.exportScopedSealed(provider, field));
                }
                store.save(envelopes);
            } finally {
                Files.deleteIfExists(marker);
            }
        }
    }

    public Profile unlock(String provider, char[] passphrase, AuditLedger audit) throws Exception {
        return unlock(provider, null, passphrase, audit);
    }

    public Profile unlock(String provider, String host, char[] passphrase, AuditLedger audit) throws Exception {
        var spec = ProviderCatalog.get(provider);
        config(provider, "validate", host);
        Path directory = root.resolve(provider);
        if (writerPending(spec.id(),directory)) throw new SecurityException("Profile is busy");
        try (var protector = new HeadlessKeyFileProtector(directory.resolve("master.key"), passphrase)) {
            var key = protector.unlock();
            if (!Files.exists(directory.resolve("profile.vault"), LinkOption.NOFOLLOW_LINKS))
                throw new SecurityException("Profile unavailable");
            LocalVault vault = verifiedVault(new FileVaultStore(directory.resolve("profile.vault")), key, spec.id(), audit);
            var config = config(provider, vault.getScopedInternal(provider, MODEL), host);
            if (host != null) vault.exportScopedSealed(provider, config.vaultSecretName()); // presence only; loadInto authenticated all entries
            if (writerPending(spec.id(),directory)) throw new SecurityException("Profile is busy");
            return new Profile(config, vault);
        }
    }

    private static LocalVault verifiedVault(FileVaultStore store, javax.crypto.SecretKey masterKey, String provider,
                                             AuditLedger audit) throws Exception {
        if (ResourceEndpoint.required(provider)) {
            return store.loadInto(masterKey, audit, fields -> fields.size() == 2
                    && fields.contains(provider + "/" + MODEL)
                    && fields.stream().anyMatch(k -> k.matches(provider + "/[a-f0-9]{64}")));
        }
        var expected = ProviderCatalog.get(provider).localOnly()
                ? java.util.Set.of(provider + "/" + MODEL)
                : java.util.Set.of(provider + "/" + MODEL, provider + "/" + KEY);
        return store.loadInto(masterKey, audit, expected::equals);
    }

    private static boolean validKey(char[] key) {
        if (key == null || key.length == 0 || key.length > 4096) return false;
        for (char c : key) if (c < '!' || c > '~') return false;
        return true;
    }
}
