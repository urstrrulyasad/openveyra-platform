package org.openveyra.cli;

import org.openveyra.security.PersistentAntiRollbackStore;
import org.openveyra.security.PersistentAntiRollbackStore.SignedPackage;
import org.openveyra.security.PersistentAntiRollbackStore.BundleStep;
import org.openveyra.security.UpdateVerifier;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.util.HexFormat;
import java.util.Set;

/** Offline comparison and protected journal: the signing authority attests the extracted chain.
 * Never run a candidate to discover its identity. No installer command is exposed here. */
final class BundleEvidence {
    private static final String GUID = "\\{[0-9A-F]{8}-(?:[0-9A-F]{4}-){3}[0-9A-F]{12}\\}";
    private static final String ZERO = "{00000000-0000-0000-0000-000000000000}";
    record Identity(String bundle, String product, String executable, String msi, String engine, String version) {}
    record Pair(Identity previous, Identity candidate) {}

    @FunctionalInterface
    interface InstalledCheck {
        void verify(Pair pair, boolean candidate) throws Exception;
    }

    private BundleEvidence() {}

    static int run(String[] args, PrintStream out, PrintStream err, Clock clock) {
        boolean json = args.length == 9 && "--json".equals(args[8]);
        try {
            if ((args.length != 8 && !json) || !args[2].matches("8|11|17|21|25")
                    || !args[6].matches("[A-Za-z0-9_.-]{1,64}")) throw new IllegalArgumentException();
            for (int i = 3; i <= 7; i++)
                if (args[i].isBlank() || args[i].startsWith("--")) throw new IllegalArgumentException();
            verifyPair(args[2], Path.of(args[3]), Path.of(args[4]), Path.of(args[5]), args[6], Path.of(args[7]), clock, null);
            if (json) out.println("{\"bundleEvidenceVerified\":true,\"installedStateChecked\":false,\"activated\":false}");
            else out.println("Both signed inventories match the staged files. Installed state not checked. Nothing executed.");
            return 0;
        } catch (Exception refused) {
            if (json) out.println("{\"bundleEvidenceVerified\":false,\"installedStateChecked\":false,\"activated\":false}");
            else err.println("Bundle evidence refused. Check the signed records, retained files and protected state.");
            return 2;
        }
    }

    static int installed(String[] args, PrintStream out, PrintStream err, Clock clock) {
        boolean json = args.length == 5 && "--json".equals(args[4]);
        try {
            if (!LocalWindowsStudio.windows() || (args.length != 4 && !json)
                    || !args[2].matches("8|11|17|21|25") || !args[3].matches("[A-Za-z0-9_.-]{1,64}"))
                throw new IllegalArgumentException();
            var windows = new WindowsMsi(args[2]);
            Path root = windows.protectedBundleRoot();
            verifyPair(args[2], root.resolve("candidate"), root.resolve("previous"), root.resolve("release.der"),
                    args[3], root.resolve("state"), clock, windows::checkBundle);
            if (json) out.println("{\"installedBundleMatched\":true,\"activated\":false}");
            else out.println("Installed registration, MSI identity and cached engine match the signed prior inventory. No activation.");
            return 0;
        } catch (Exception refused) {
            if (json) out.println("{\"installedBundleMatched\":false,\"activated\":false}");
            else err.println("Installed bundle not confirmed. Check the signed pair, maintenance permissions and Windows state.");
            return 2;
        }
    }

    static int inspectPending(String[] args, PrintStream out, PrintStream err, Clock clock) {
        boolean json = args.length == 5 && "--json".equals(args[4]);
        try {
            if (!LocalWindowsStudio.windows() || (args.length != 4 && !json)
                    || !args[2].matches("8|11|17|21|25") || args[3].startsWith("--") || !args[3].matches("[A-Za-z0-9_.-]{1,64}"))
                throw new IllegalArgumentException();
            var windows = new WindowsMsi(args[2]);
            var result = inspectPending(args[2], windows.protectedBundleRoot(), args[3], clock, windows::inspectInstalled);
            String action = switch (result) {
                case CONFIRM_CANDIDATE -> "confirm-bundle";
                case CONFIRM_PREVIOUS -> "confirm-bundle-rollback";
                default -> throw new SecurityException();
            };
            if (json) out.println("{\"nextAction\":\"" + action + "\",\"activated\":false,\"journalChanged\":false}");
            else out.println("Verified installed identity. Eligible confirmation: " + action
                    + ". No installer started. Journal unchanged.");
            return 0;
        } catch (Exception refused) {
            if (json) out.println("{\"nextAction\":\"MANUAL_REVIEW\",\"activated\":false,\"journalChanged\":false}");
            else err.println("No safe confirmation identified. Preserve both inventories and the journal for manual review.");
            return 2;
        }
    }

    @FunctionalInterface interface InstalledProbe { BundleStep inspect(Pair pair) throws Exception; }

    static BundleStep inspectPending(String major, Path root, String keyId, Clock clock, InstalledProbe probe)
            throws Exception {
        var next = stage(root.resolve("candidate"), keyId);
        var prior = stage(root.resolve("previous"), keyId);
        var key = OfflineUpdateCommand.key(OfflineUpdateCommand.readBounded(root.resolve("release.der"), 4096));
        var store = new PersistentAntiRollbackStore(root.resolve("state"));
        return store.inspectBundle(next, prior, key, clock, () -> {
            var pair = inspectPair(next, prior, major);
            BundleStep result;
            try {
                result = probe.inspect(pair);
            } catch (Exception unavailable) {
                throw new IOException("Installed Windows bundle not confirmed", unavailable);
            }
            // The store reauthenticates the inventory, not its external chain.
            inspectPair(next, prior, major);
            return result;
        });
    }

    static int maintenance(String[] args, PrintStream out, PrintStream err, Clock clock) {
        try {
            if (args.length != 5 || !"update".equals(args[0]) || !args[2].matches("8|11|17|21|25")
                    || !args[3].matches("[A-Za-z0-9_.-]{1,64}") || !"--confirm-offline".equals(args[4])
                    || !LocalWindowsStudio.windows()) throw new IllegalArgumentException();
            BundleStep step = switch (args[1]) {
                case "prepare-bundle" -> BundleStep.PREPARE;
                case "confirm-bundle" -> BundleStep.CONFIRM_CANDIDATE;
                case "confirm-bundle-rollback" -> BundleStep.CONFIRM_PREVIOUS;
                default -> throw new IllegalArgumentException();
            };
            var windows = new WindowsMsi(args[2]);
            Path root = windows.protectedBundleRoot();
            reconcile(step, args[2], root.resolve("candidate"), root.resolve("previous"),
                    root.resolve("release.der"), args[3], root.resolve("state"), clock, windows::checkBundle);
            out.println(switch (step) {
                case PREPARE -> "Original verified. Windows bundle maintenance recorded as pending. No installer started.";
                case CONFIRM_CANDIDATE -> "New Windows bundle verified and sequence committed. No installer started.";
                case CONFIRM_PREVIOUS -> "Original Windows bundle verified. Sequence unchanged. No installer started.";
            });
            return 0;
        } catch (Exception refused) {
            err.println("Windows bundle operation not confirmed. Preserve both signed inventories and state; inspect recovery status.");
            return 2;
        }
    }

    static void reconcile(BundleStep step, String major, Path nextDir, Path priorDir, Path keyFile, String keyId,
                          Path state, Clock clock, InstalledCheck probe) throws Exception {
        var next = stage(nextDir, keyId);
        var prior = stage(priorDir, keyId);
        var key = OfflineUpdateCommand.key(OfflineUpdateCommand.readBounded(keyFile, 4096));
        var store = new PersistentAntiRollbackStore(state);
        store.recordBundleStep(next, prior, key, clock, step, () -> {
            boolean candidate = step == BundleStep.CONFIRM_CANDIDATE;
            var pair = inspectPair(next, prior, major);
            try {
                probe.verify(pair, candidate);
            } catch (Exception unavailable) {
                throw new IOException("Installed Windows bundle not confirmed", unavailable);
            }
            inspectPair(next, prior, major);
        });
    }

    private static Pair inspectPair(SignedPackage next, SignedPackage prior, String major)
            throws IOException {
        if (MsiUpdateCommand.version(next.manifest().versionLabel())
                <= MsiUpdateCommand.version(prior.manifest().versionLabel())) throw new SecurityException();
        var before = inspect(prior, major);
        var after = inspect(next, major);
        if (Set.of(before.bundle, before.product, after.bundle, after.product).size() != 4
                || before.executable.equals(after.executable) || before.msi.equals(after.msi))
            throw new SecurityException();
        return new Pair(before, after);
    }

    static void verifyPair(String major, Path nextDir, Path priorDir, Path keyFile, String keyId, Path state,
                           Clock clock, InstalledCheck check) throws Exception {
        var next = stage(nextDir, keyId);
        var prior = stage(priorDir, keyId);
        var key = OfflineUpdateCommand.key(OfflineUpdateCommand.readBounded(keyFile, 4096));
        var store = new PersistentAntiRollbackStore(state);
        store.verifySignedPair(next, prior, key, clock);
        var pair = inspectPair(next, prior, major);
        if (check != null) {
            check.verify(pair, false);
            // The installed-state check may take time. Rehash all retained
            // chain files, not just the signed inventory records, before success.
            inspectPair(next, prior, major);
        }
        // Recheck both signatures, expiry, revocation, pending work and floor after long reads.
        store.verifySignedPair(next, prior, key, clock);
    }

    private static SignedPackage stage(Path dir, String expected) throws IOException {
        if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) throw new SecurityException();
        var manifest = OfflineUpdateCommand.manifest(OfflineUpdateCommand.readBounded(dir.resolve("manifest.txt"),8192));
        var payload = dir.resolve("payload.bin");
        if (!expected.equals(manifest.keyId()) || !Files.isRegularFile(payload, LinkOption.NOFOLLOW_LINKS)
                || Files.size(payload) > 2048) throw new SecurityException();
        return new SignedPackage(manifest, payload);
    }

    private static Identity inspect(SignedPackage stage, String major) throws IOException {
        byte[] record = OfflineUpdateCommand.readBounded(stage.payload(),2048);
        // Authenticate exactly the bytes parsed, not a later independent path read.
        if (!hex(sha256().digest(record)).equalsIgnoreCase(stage.manifest().payloadSha256()))
            throw new SecurityException();
        String[] lines = new String(record, StandardCharsets.US_ASCII).split("\n",-1);
        String suffix = "-5A18-4F6D-9B72-3C8C4E12" + "0".repeat(4-major.length()) + major + "}";
        if (lines.length != 11 || !lines[10].isEmpty() || !lines[0].equals("OPENVEYRA_BURN_V1")
                || !lines[1].equals("jdkMajor=" + major)
                || !lines[2].equals("version=" + stage.manifest().versionLabel())
                || !lines[3].equals("bundleUpgradeCode={D4B2C9A1" + suffix)
                || !lines[4].equals("msiUpgradeCode={D4B2C9A0" + suffix)) throw new SecurityException();
        String bundle = field(lines[5],"bundleId=",GUID), product = field(lines[6],"productCode=",GUID);
        String exe = field(lines[7],"bundleSha256=","[0-9a-f]{64}");
        String engine = field(lines[8],"engineSha256=","[0-9a-f]{64}");
        String msi = field(lines[9],"msiSha256=","[0-9a-f]{64}");
        // No shared identifiers between identity roles; engine bytes may be reused across versions.
        Set.of(ZERO, "{D4B2C9A1" + suffix, "{D4B2C9A0" + suffix, bundle, product);
        Set.of(exe,engine,msi);
        verify(stage.payload().resolveSibling("bundle.exe"),exe);
        verify(stage.payload().resolveSibling("engine.exe"),engine);
        verify(stage.payload().resolveSibling("embedded.msi"),msi);
        return new Identity(bundle,product,exe,msi,engine,stage.manifest().versionLabel());
    }

    private static String field(String line, String key, String pattern) {
        if (!line.startsWith(key) || !line.substring(key.length()).matches(pattern)) throw new SecurityException();
        return line.substring(key.length());
    }

    static void verify(Path path, String expected) throws IOException {
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) throw new SecurityException();
        var digest = sha256();
        long total = 0;
        try (var input = Files.newInputStream(path,LinkOption.NOFOLLOW_LINKS)) {
            byte[] buffer = new byte[65536];
            for (int n; (n=input.read(buffer)) != -1;) {
                if ((total += n) > UpdateVerifier.MAX_FILE_BYTES) throw new SecurityException();
                digest.update(buffer,0,n);
            }
        }
        if (total == 0 || !hex(digest.digest()).equals(expected)) throw new SecurityException("Artifact digest mismatch");
    }

    private static MessageDigest sha256() {
        try { return MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException impossible) { throw new AssertionError(impossible); }
    }
    private static String hex(byte[] data) { return HexFormat.of().formatHex(data); }
}
