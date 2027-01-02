package org.openveyra.cli;

import org.openveyra.security.PersistentAntiRollbackStore;
import org.openveyra.security.PersistentAntiRollbackStore.SignedPackage;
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

/** Offline comparison only: the signing authority attests the extracted chain.
 * Never run a candidate to discover its identity. No installer command is exposed here. */
final class BundleEvidence {
    private static final String GUID = "\\{[0-9A-F]{8}-(?:[0-9A-F]{4}-){3}[0-9A-F]{12}\\}";
    private static final String ZERO = "{00000000-0000-0000-0000-000000000000}";
    private record Identity(String bundle, String product, String executable, String msi) {}

    private BundleEvidence() {}

    static int run(String[] args, PrintStream out, PrintStream err, Clock clock) {
        boolean json = args.length == 9 && "--json".equals(args[8]);
        try {
            if ((args.length != 8 && !json) || !args[2].matches("8|11|17|21|25")
                    || !args[6].matches("[A-Za-z0-9_.-]{1,64}")) throw new IllegalArgumentException();
            for (int i = 3; i <= 7; i++)
                if (args[i].isBlank() || args[i].startsWith("--")) throw new IllegalArgumentException();
            var next = stage(Path.of(args[3]), args[6]);
            var prior = stage(Path.of(args[4]), args[6]);
            if (MsiUpdateCommand.version(next.manifest().versionLabel())
                    <= MsiUpdateCommand.version(prior.manifest().versionLabel())) throw new SecurityException();
            var key = OfflineUpdateCommand.key(OfflineUpdateCommand.readBounded(Path.of(args[5]), 4096));
            var store = new PersistentAntiRollbackStore(Path.of(args[7]));
            store.verifySignedPair(next, prior, key, clock);
            var before = inspect(prior, args[2]);
            var after = inspect(next, args[2]);
            if (Set.of(before.bundle, before.product, after.bundle, after.product).size() != 4
                    || before.executable.equals(after.executable) || before.msi.equals(after.msi))
                throw new SecurityException();
            // Recheck both signatures, expiry, revocation, pending work and floor after long reads.
            store.verifySignedPair(next, prior, key, clock);
            if (json) out.println("{\"bundleEvidenceVerified\":true,\"installedStateChecked\":false,\"activated\":false}");
            else out.println("Both signed inventories match the staged files. Installed state not checked. Nothing executed.");
            return 0;
        } catch (Exception refused) {
            if (json) out.println("{\"bundleEvidenceVerified\":false,\"installedStateChecked\":false,\"activated\":false}");
            else err.println("Bundle evidence refused. Check the signed records, retained files and protected state.");
            return 2;
        }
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
        return new Identity(bundle,product,exe,msi);
    }

    private static String field(String line, String key, String pattern) {
        if (!line.startsWith(key) || !line.substring(key.length()).matches(pattern)) throw new SecurityException();
        return line.substring(key.length());
    }

    private static void verify(Path path, String expected) throws IOException {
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
        if (total == 0 || !hex(digest.digest()).equals(expected)) throw new SecurityException();
    }

    private static MessageDigest sha256() {
        try { return MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException impossible) { throw new AssertionError(impossible); }
    }
    private static String hex(byte[] data) { return HexFormat.of().formatHex(data); }
}
