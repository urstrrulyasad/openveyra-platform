package org.openveyra.cli;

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
