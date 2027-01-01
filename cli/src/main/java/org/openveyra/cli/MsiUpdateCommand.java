package org.openveyra.cli;

import org.openveyra.security.PersistentAntiRollbackStore;
import org.openveyra.security.PersistentAntiRollbackStore.SignedPackage;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Path;
import java.time.Clock;

/** Explicit maintenance only. Not reachable from verification, Studio, startup or an agent. */
final class MsiUpdateCommand implements PersistentAntiRollbackStore.OfflineInstaller {
    enum Presence { EXACT, ABSENT, OTHER }
    interface Installer {
        boolean relatedBundle() throws IOException;
        String productCode(SignedPackage item, boolean requireRollback) throws IOException;
        Presence presence(SignedPackage item, String code) throws IOException;
        int install(SignedPackage item) throws IOException;
    }

    private final Installer installer;
    private final SignedPackage candidate, previous;
    private String nextCode;

    MsiUpdateCommand(Installer installer, SignedPackage candidate, SignedPackage previous) {
        this.installer = installer;
        this.candidate = candidate;
        this.previous = previous;
        if (version(candidate.manifest().versionLabel()) <= version(previous.manifest().versionLabel()))
            throw new SecurityException("A higher MSI version is required");
    }

    static long version(String label) {
        if (!label.matches("(0|[1-9][0-9]{0,2})\\.(0|[1-9][0-9]{0,2})\\.(0|[1-9][0-9]{0,4})"))
            throw new IllegalArgumentException("Invalid MSI version");
        String[] parts = label.split("\\.");
        int a = Integer.parseInt(parts[0]), b = Integer.parseInt(parts[1]), c = Integer.parseInt(parts[2]);
        if (a > 255 || b > 255 || c > 65535) throw new IllegalArgumentException("Invalid MSI version");
        return ((long) a << 24) | ((long) b << 16) | c;
    }

    private static SignedPackage read(Path stage, String keyId) throws IOException {
        var manifest = OfflineUpdateCommand.manifest(OfflineUpdateCommand.readBounded(stage.resolve("manifest.txt"), 8192));
        if (!keyId.equals(manifest.keyId())) throw new SecurityException();
        return new SignedPackage(manifest, stage.resolve("package.msi"));
    }

    static int run(String[] args, PrintStream out, PrintStream err) {
        if (args.length != 5 || !args[0].equals("update")
                || !(args[1].equals("activate-msi") || args[1].equals("recover-msi"))
                || !args[2].matches("8|11|17|21|25") || !args[3].matches("[A-Za-z0-9_.-]{1,64}")
                || !args[4].equals("--confirm-offline") || !LocalWindowsStudio.windows()) {
            err.println("Expected Windows offline MSI maintenance with a supported JDK, key ID and explicit confirmation.");
            return 2;
        }
        try {
            boolean recovery = args[1].equals("recover-msi");
            WindowsMsi windows = new WindowsMsi(args[2]);
            Path root = windows.protectedRoot();
            var next = read(root.resolve("candidate"), args[3]);
            var prior = read(root.resolve("previous"), args[3]);
            var key = OfflineUpdateCommand.key(OfflineUpdateCommand.readBounded(root.resolve("release.der"), 4096));
            var store = new PersistentAntiRollbackStore(root.resolve("state"));
            var result = store.installSignedPair(next, prior, key, Clock.systemUTC(),
                    new MsiUpdateCommand(windows, next, prior), recovery);
            if (result == PersistentAntiRollbackStore.Outcome.RESTORED) {
                out.println("Previous MSI verified after rollback. Sequence unchanged.");
                return recovery ? 0 : 3;
            }
            out.println("Installed MSI verified and committed. No service started.");
            return 0;
        } catch (Exception refused) {
            err.println("MSI maintenance not confirmed. Inspect Windows Installer, protected state and recovery marker.");
            return 2;
        }
    }

    private void requireDirect() throws IOException {
        if (installer.relatedBundle()) throw new IOException("Related Windows EXE registration");
    }

    @Override public void preflight() throws IOException {
        requireDirect();
        nextCode = installer.productCode(candidate, true);
        String previousCode = installer.productCode(previous, false);
        if (nextCode.equals(previousCode) || installer.presence(previous, previousCode) != Presence.EXACT)
            throw new SecurityException("Expected installed prior product");
    }

    @Override public boolean applyAndCheck() throws IOException {
        if (nextCode == null) throw new SecurityException("Missing MSI preflight");
        requireDirect();
        int code = installer.install(candidate);
        requireDirect();
        // 1603: completed fatal error. Native rollback must still be independently confirmed.
        if (code == 1603) return false;
        if (code != 0) throw new IOException("Installer outcome requires operator review");
        return installer.presence(candidate, nextCode) == Presence.EXACT;
    }

    @Override public boolean restoreAndCheck() throws IOException {
        // The store authenticates only the previous package before this recovery branch.
        // Never open candidate MSI metadata here, uninstall a product or bypass a downgrade guard.
        requireDirect();
        String previousCode = installer.productCode(previous, false);
        return switch (installer.presence(previous, previousCode)) {
            case EXACT -> true;
            case ABSENT -> {
                requireDirect();
                int result = installer.install(previous);
                requireDirect();
                yield result == 0 && installer.presence(previous, previousCode) == Presence.EXACT;
            }
            case OTHER -> false;
        };
    }

    @Override public boolean committedVersionPresent() throws IOException {
        requireDirect();
        return installer.presence(candidate, installer.productCode(candidate, true)) == Presence.EXACT;
    }
}
