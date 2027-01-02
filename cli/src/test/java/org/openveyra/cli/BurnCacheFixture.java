package org.openveyra.cli;

import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;

/** Native read-only hosted CI fixture; never compiled into the installed CLI. */
final class BurnCacheFixture {
    public static void main(String[] args) throws Exception {
        if (!"true".equals(System.getenv("GITHUB_ACTIONS"))
                || !"github-hosted".equals(System.getenv("RUNNER_ENVIRONMENT"))
                || !System.getProperty("os.name").startsWith("Windows")
                || args.length != 5 || !args[4].matches("[0-9a-f]{64}"))
            throw new IllegalArgumentException("Disposable native fixture required");
        WindowsMsi windows = new WindowsMsi(args[0]);
        windows.checkBurnCache(args[1], args[2], args[3], args[4]);
        // Check the actual sibling MSI built by WiX, not a path from the registry.
        Path workspace = Path.of(System.getenv("GITHUB_WORKSPACE")).toRealPath();
        String leaf = WindowsMsi.cacheLeaf(args[0], args[3]);
        Path msi = workspace.resolve("target/dist/jdk" + args[0]).resolve(leaf.substring(0, leaf.length()-4) + ".msi");
        if (!Files.isRegularFile(msi, LinkOption.NOFOLLOW_LINKS) || !msi.toRealPath().equals(msi)
                || !args[2].equals(windows.inspectDatabase(msi, args[3], true)))
            throw new AssertionError("Original stage MSI product mismatch");
        // Different yet syntactically valid digest; no installer/cache modifications.
        String wrongHash = (args[4].charAt(0) == '0' ? "1" : "0") + args[4].substring(1);
        try {
            windows.checkBurnCache(args[1], args[2], args[3], wrongHash);
        } catch (SecurityException refused) {
            if (!"Artifact digest mismatch".equals(refused.getMessage())) throw refused;
            return;
        }
        throw new AssertionError("Incorrect cached-engine digest accepted");
    }
}
