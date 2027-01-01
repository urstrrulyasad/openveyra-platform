package org.openveyra.collector;

import org.openveyra.security.HeadlessKeyFileProtector;

import java.io.PrintStream;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.function.Function;

/** Local hidden console prompts only; this operation has no HTTP equivalent. */
final class ChangePassphrase {
    private ChangePassphrase() {}

    static int run(Path file, Function<String,char[]> prompt, PrintStream out, PrintStream err) {
        if (prompt == null) {
            err.println("An interactive terminal is required.");
            return 2;
        }
        char[] current = null, next = null, confirmation = null;
        try {
            current = prompt.apply("Current key passphrase: ");
            next = prompt.apply("New key passphrase (12+ characters): ");
            confirmation = prompt.apply("Confirm new key passphrase: ");
            if (next == null || !Arrays.equals(next, confirmation)) {
                err.println("New passphrases did not match. Nothing changed.");
                return 2;
            }
            try (var protector = new HeadlessKeyFileProtector(file, current)) {
                protector.changePassphrase(next);
            }
            out.println("Key passphrase changed. Back up the new protected key file separately.");
            return 0;
        } catch (Exception refused) {
            err.println("Passphrase change refused. Check current key, passphrases and local permissions.");
            return 2;
        } finally {
            for (char[] secret : new char[][]{current, next, confirmation})
                if (secret != null) Arrays.fill(secret, '\0');
        }
    }
}
