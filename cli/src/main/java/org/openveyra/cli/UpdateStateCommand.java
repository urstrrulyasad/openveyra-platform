package org.openveyra.cli;

import org.openveyra.security.PersistentAntiRollbackStore;

import java.io.PrintStream;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/** Explicit local administration of the protected anti-rollback floor and permanent revocation list. */
final class UpdateStateCommand {
    private UpdateStateCommand() {}

    static int run(String[] args, PrintStream out, PrintStream err) {
        try {
            if (args.length < 3) throw new IllegalArgumentException("Missing state command");
            String action = args[2];
            Set<String> fields = switch (action) {
                case "init" -> Set.of("--state", "--installed-sequence");
                case "status", "recovery" -> Set.of("--state");
                case "revoke" -> Set.of("--state", "--key-id");
                default -> throw new IllegalArgumentException("Unknown state command");
            };
            Map<String, String> values = new HashMap<>();
            boolean json = false;
            for (int i = 3; i < args.length; i++) {
                String flag = args[i];
                if (flag.equals("--json") && !json) { json = true; continue; }
                if (!fields.contains(flag) || i + 1 == args.length || args[i + 1].startsWith("--")
                        || values.putIfAbsent(flag, args[++i]) != null)
                    throw new IllegalArgumentException("Unknown or duplicate state argument");
            }
            if (!values.keySet().equals(fields)) throw new IllegalArgumentException("Incomplete state arguments");
            Path path = Path.of(values.get("--state"));
            PersistentAntiRollbackStore store;
            if (action.equals("init")) {
                String value = values.get("--installed-sequence");
                if (!value.matches("0|[1-9][0-9]{0,18}"))
                    throw new IllegalArgumentException("Invalid installed sequence");
                // No defaults, no automatic overwrite, no reset of lost state or marker.
                store = PersistentAntiRollbackStore.initialize(path, Long.parseLong(value));
            } else {
                store = new PersistentAntiRollbackStore(path);
                if (action.equals("revoke")) store.revokeKey(values.get("--key-id"));
            }
            if (action.equals("recovery")) {
                var report = store.recoveryStatus();
                if (json) {
                    out.printf(java.util.Locale.ROOT,
                            "{\"installedSequence\":%d,\"phase\":\"%s\",\"activationPerformed\":false}%n",
                            report.installedSequence(), report.phase());
                } else {
                    out.printf("Installed sequence: %d%nRecovery phase: %s%n", report.installedSequence(), report.phase());
                    out.println(switch (report.phase()) {
                        case CLEAR -> "No pending marker. This does not verify installed package health.";
                        case RESTORE_PREVIOUS -> "Uncommitted transaction. Check package manager state before recover-deb or direct recover-msi with the original pair.";
                        case CHECK_COMMITTED -> "New sequence committed. Verify with the matching DEB or direct MSI adapter; do not downgrade.";
                        case BUNDLE_PENDING -> "Windows EXE work pending. Use update inspect-bundle before confirming the candidate or the original. Do not run direct MSI recovery.";
                        case BUNDLE_COMMITTED -> "Windows EXE sequence committed. Use update inspect-bundle; only confirm-bundle is eligible. Never downgrade.";
                        case LEGACY_NATIVE -> "Legacy native journal. Preserve state and original signed material. Review with the trusted maintenance CLI version that created it; this version cannot confirm recovery.";
                        case MANUAL_REVIEW -> "Inconsistent, unsafe or revoked recovery information. Preserve files for operator review.";
                    });
                }
                return report.phase() == PersistentAntiRollbackStore.RecoveryPhase.CLEAR ? 0 : 2;
            }
            var state = store.snapshot();
            String keys = String.join("\",\"", new TreeSet<>(state.revokedKeys()));
            if (json) {
                out.printf("{\"installedSequence\":%d,\"revokedKeyIds\":[%s],\"activationPerformed\":false}%n",
                        state.sequence(), keys.isEmpty() ? "" : "\"" + keys + "\"");
            } else {
                out.printf("Installed sequence: %d%n", state.sequence());
                out.println("Revoked key IDs: " + (keys.isEmpty() ? "(none)" : String.join(", ", new TreeSet<>(state.revokedKeys()))));
                out.println("No update activated.");
            }
            return 0;
        } catch (Exception e) {
            err.println("Update-state operation refused. Check command arguments and protected local state/lock files. Existing state is never reset.");
            return 2;
        }
    }
}
