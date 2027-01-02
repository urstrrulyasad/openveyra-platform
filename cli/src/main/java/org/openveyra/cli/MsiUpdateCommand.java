package org.openveyra.cli;

import org.openveyra.security.PersistentAntiRollbackStore;
import org.openveyra.security.PersistentAntiRollbackStore.SignedPackage;
import org.openveyra.security.PersistentAntiRollbackStore.NativeRecoveryStep;
import org.openveyra.security.PersistentAntiRollbackStore.RecoveryPhase;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Path;
import java.time.Clock;

/** Explicit maintenance only. Not reachable from verification, Studio, startup or an agent. */
final class MsiUpdateCommand implements PersistentAntiRollbackStore.OfflineInstaller {
    enum Presence { EXACT, ABSENT, OTHER }
    interface Installer {
        boolean relatedBundle() throws IOException;
        void requireNoKnownTargetProcess() throws IOException;
        String productCode(SignedPackage item, boolean requireRollback) throws IOException;
        Presence presence(SignedPackage item, String code) throws IOException;
        int install(SignedPackage item) throws IOException;
    }

    private final Installer installer;
    private final SignedPackage candidate, previous;
    private String nextCode;
    private boolean completedFatalAttempt;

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

    static SignedPackage read(Path stage, String keyId) throws IOException {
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
            Path root = windows.protectedRoot(recovery);
            var next = read(root.resolve("candidate"), args[3]);
            var prior = read(root.resolve("previous"), args[3]);
            var key = OfflineUpdateCommand.key(OfflineUpdateCommand.readBounded(root.resolve("release.der"), 4096));
            var store = new PersistentAntiRollbackStore(root.resolve("state"));
            var result = store.installSignedPair(next, prior, key, Clock.systemUTC(),
                    new MsiUpdateCommand(windows, next, prior), recovery);
            if (result == PersistentAntiRollbackStore.Outcome.RESTORED) {
                out.println("Previous MSI installation verified. Sequence unchanged. Per-user database compatibility not checked.");
                return recovery ? 0 : 3;
            }
            out.println("Installed MSI verified and committed. No service started.");
            return 0;
        } catch (AbsentSchemaUnconfirmed refused) {
            err.println("Interrupted MSI family absent; prior schema compatibility is unconfirmed. Preserve the journal and independently review retained per-user database backups.");
            return 2;
        } catch (Exception refused) {
            err.println("MSI maintenance not confirmed. Inspect Windows Installer, protected state and recovery marker.");
            return 2;
        }
    }

    static int inspect(String[] args, PrintStream out, PrintStream err) {
        if (!(args.length == 4 || args.length == 5 && "--json".equals(args[4]))
                || !"update".equals(args[0]) || !"inspect-msi".equals(args[1])
                || !args[2].matches("8|11|17|21|25") || !args[3].matches("[A-Za-z0-9_.-]{1,64}")
                || !LocalWindowsStudio.windows()) {
            err.println("Expected Windows MSI inspection with a supported JDK, key ID and optional --json.");
            return 2;
        }
        try {
            WindowsMsi windows = new WindowsMsi(args[2]);
            Path root = windows.protectedRoot(false);
            var next = read(root.resolve("candidate"),args[3]);
            var prior = read(root.resolve("previous"),args[3]);
            var key = OfflineUpdateCommand.key(OfflineUpdateCommand.readBounded(root.resolve("release.der"),4096));
            var store = new PersistentAntiRollbackStore(root.resolve("state"));
            var adapter = new MsiUpdateCommand(windows,next,prior);
            var step = store.inspectNativeRecovery(next,prior,key,Clock.systemUTC(),adapter::inspectRecovery);
            if (args.length == 5) out.println("{\"jdkMajor\":" + args[2] + ",\"nextAction\":\"" + step
                    + "\",\"activationPerformed\":false}");
            else out.println("MSI recovery observation: " + step + ". No package or state changed.");
            return out.checkError() ? 2 : 0;
        } catch (AbsentSchemaUnconfirmed refused) {
            err.println("MSI recovery inspection refused: absent family is not proof of unchanged per-user database schema. Preserve the journal for manual review.");
            return 2;
        } catch (Exception refused) {
            err.println("MSI recovery inspection refused. Keep both packages and protected state; review manually.");
            return 2;
        }
    }

    NativeRecoveryStep inspectRecovery(RecoveryPhase phase) throws IOException {
        requireDirect();
        String next = installer.productCode(candidate,true), prior = installer.productCode(previous,false);
        if (next.equals(prior)) throw new SecurityException("Ambiguous MSI product codes");
        Presence nextState = installer.presence(candidate,next), priorState = installer.presence(previous,prior);
        requireDirect();
        return inspectPresence(phase,nextState,priorState);
    }

    static NativeRecoveryStep inspectPresence(RecoveryPhase phase, Presence next, Presence prior) {
        if (phase == RecoveryPhase.CHECK_COMMITTED && next == Presence.EXACT && prior == Presence.OTHER)
            return NativeRecoveryStep.CONFIRM_COMMITTED;
        if (phase == RecoveryPhase.RESTORE_PREVIOUS) {
            if (next == Presence.OTHER && prior == Presence.EXACT) return NativeRecoveryStep.CONFIRM_PREVIOUS;
            if (next == Presence.ABSENT && prior == Presence.ABSENT) throw new AbsentSchemaUnconfirmed();
        }
        throw new SecurityException("Uncertain installed product");
    }

    private void requireDirect() throws IOException {
        if (installer.relatedBundle()) throw new IOException("Related Windows EXE registration");
    }

    // Recheck both conditions after product observation. An exact MSI match
    // alone cannot confirm direct ownership if Burn registered during the query.
    private void requireQuiescentDirect() throws IOException {
        requireDirect();
        installer.requireNoKnownTargetProcess();
    }

    private static final class AbsentSchemaUnconfirmed extends SecurityException {}

    @Override public void preflight() throws IOException {
        completedFatalAttempt = false;
        requireQuiescentDirect();
        nextCode = installer.productCode(candidate, true);
        String previousCode = installer.productCode(previous, false);
        if (nextCode.equals(previousCode) || installer.presence(previous, previousCode) != Presence.EXACT)
            throw new SecurityException("Expected installed prior product");
        requireQuiescentDirect();
    }

    @Override public boolean applyAndCheck() throws IOException {
        completedFatalAttempt = false;
        if (nextCode == null) throw new SecurityException("Missing MSI preflight");
        requireQuiescentDirect();
        int code = installer.install(candidate);
        requireQuiescentDirect();
        // 1603: completed fatal error. Native rollback must still be independently confirmed.
        if (code == 1603) {
            completedFatalAttempt = true;
            return false;
        }
        if (code != 0) throw new IOException("Installer outcome requires operator review");
        boolean exact = installer.presence(candidate, nextCode) == Presence.EXACT;
        requireQuiescentDirect();
        return exact;
    }

    @Override public boolean restoreAndCheck() throws IOException {
        return restorePrevious(false);
    }

    @Override public boolean restoreAndCheck(PersistentAntiRollbackStore.RecoveryCandidateCheck candidateCheck,
                                            boolean interruptedRecovery) throws IOException {
        return restorePrevious(!interruptedRecovery);
    }

    private boolean restorePrevious(boolean sameInvocation) throws IOException {
        boolean mayReinstallAfterFatal = sameInvocation && completedFatalAttempt;
        completedFatalAttempt = false;
        // The store authenticates only the previous package before this recovery branch.
        // Never open candidate MSI metadata here, uninstall a product or bypass a downgrade guard.
        requireQuiescentDirect();
        String previousCode = installer.productCode(previous, false);
        Presence presence = installer.presence(previous, previousCode);
        installer.requireNoKnownTargetProcess();
        boolean restored = switch (presence) {
            case EXACT -> true;
            case ABSENT -> {
                // An absent machine product says nothing about schema retained
                // in another account's LocalAppData. Only a completed fatal
                // attempt in this same signed activation may replay the prior
                // package under the original exclusive maintenance conditions.
                if (!mayReinstallAfterFatal) throw new AbsentSchemaUnconfirmed();
                requireQuiescentDirect();
                if (installer.presence(previous, previousCode) != Presence.ABSENT)
                    throw new IOException("Installed MSI family changed before rollback");
                requireQuiescentDirect();
                int result = installer.install(previous);
                requireQuiescentDirect();
                yield result == 0 && installer.presence(previous, previousCode) == Presence.EXACT;
            }
            case OTHER -> false;
        };
        requireQuiescentDirect();
        return restored;
    }

    @Override public boolean committedVersionPresent() throws IOException {
        requireQuiescentDirect();
        boolean exact = installer.presence(candidate, installer.productCode(candidate, true)) == Presence.EXACT;
        requireQuiescentDirect();
        return exact;
    }
}
