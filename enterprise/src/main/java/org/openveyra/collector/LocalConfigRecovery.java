package org.openveyra.collector;

import org.openveyra.security.HeadlessKeyFileProtector;
import org.openveyra.security.RecoveryManager;

import javax.crypto.spec.SecretKeySpec;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

/** Offline export to a new directory only. A snapshot is not permission to apply a policy. */
final class LocalConfigRecovery {
    private LocalConfigRecovery() {}

    static void usage(PrintStream out) {
        out.println("openveyra manage recovery config-backup <new-snapshot-dir> <config-file> [more-files...]");
        out.println("openveyra manage recovery config-verify <snapshot-dir> <saved-id>");
        out.println("openveyra manage recovery config-restore <snapshot-dir> <saved-id> <new-directory>");
        out.println("openveyra manage recovery config-change-passphrase");
        out.println("Linux config commands: optionally append --key-dir <absolute-private-directory>");
        out.println("Config backup, verify and restore: optionally append --json for a success receipt (interactive terminal, no stdout redirection)");
    }

    static int run(String[] args, Path keyFile, LocalH2RecoveryCommand.SecretPrompt prompt,
                   PrintStream out, PrintStream err) {
        char[] secret = null, confirm = null;
        byte[] key = null;
        try {
            boolean json = args.length >= 2 && "--json".equals(args[args.length-1]);
            if (json) args = Arrays.copyOf(args,args.length-1);
            String keyDir = null;
            if (args.length >= 3 && "--key-dir".equals(args[args.length - 2])) {
                keyDir = args[args.length - 1];
                args = Arrays.copyOf(args, args.length - 2);
            }
            if (args.length == 1 && "config-change-passphrase".equals(args[0])) {
                if (json) throw new IllegalArgumentException();
                if (keyDir != null) keyFile = H2KeyDirectory.selectConfig(keyDir, false);
                return ChangePassphrase.run(keyFile,prompt == null ? null : prompt::read,out,err);
            }
            if (args.length < 3 || args.length > 130 || prompt == null) throw new IllegalArgumentException();
            boolean create = args[0].equals("config-backup");
            boolean restore = args[0].equals("config-restore");
            Path snapshot = path(args[1]);
            var sources = new ArrayList<Path>();
            Path target = null;
            if (create) {
                requireUnused(snapshot);
                long total = 0;
                var names = new HashSet<String>();
                for (int i = 2; i < args.length; i++) {
                    Path file = path(args[i]);
                    String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
                    if (!(name.matches("[a-z0-9_.-]{1,116}\\.(conf|properties|policy|json|ini|yaml|yml|toml|xml)")
                            || name.equals(".openveyra-java-version")) || !names.add(name)
                            || !Files.isRegularFile(file,NOFOLLOW_LINKS)
                            || !file.toRealPath().equals(file.toRealPath(NOFOLLOW_LINKS))
                            || (total += Files.size(file)) > 64L * 1024 * 1024)
                        throw new IllegalArgumentException();
                    sources.add(file);
                }
            } else {
                if ((!restore && !"config-verify".equals(args[0])) || args.length != (restore ? 4 : 3)
                        || !args[2].matches("[a-f0-9]{64}") || !Files.isDirectory(snapshot,NOFOLLOW_LINKS))
                    throw new IllegalArgumentException();
                if (restore) {
                    target = path(args[3]);
                    requireUnused(target);
                    if (target.getParent().toRealPath().startsWith(snapshot.toRealPath()))
                        throw new SecurityException();
                }
            }
            if (keyDir != null) {
                if (!create && !snapshot.toRealPath().equals(snapshot.toRealPath(NOFOLLOW_LINKS)))
                    throw new SecurityException();
                var separate = new ArrayList<>(sources);
                separate.add(snapshot);
                if (target != null) separate.add(target);
                keyFile = H2KeyDirectory.selectConfig(keyDir, create, separate.toArray(Path[]::new));
            }
            boolean initialize = create && Files.notExists(keyFile,NOFOLLOW_LINKS);
            secret = prompt.read("Configuration backup key passphrase (12+ characters): ");
            if (secret == null || secret.length < 12 || secret.length > 4096) throw new SecurityException();
            if (initialize) {
                confirm = prompt.read("Confirm new configuration passphrase: ");
                if (!Arrays.equals(secret,confirm)) throw new SecurityException();
            }
            try (var protector = new HeadlessKeyFileProtector(keyFile,secret)) {
                key = protector.unlockOrCreate(initialize).getEncoded();
                var mac = new SecretKeySpec(key,"HmacSHA256");
                if (create) {
                    String id = RecoveryManager.createPinnedSnapshot(snapshot,sources,mac);
                    if (json) RecoveryReceipt.write(out,RecoveryReceipt.Action.CONFIG_BACKUP,id);
                    else {
                        out.println("Configuration snapshot authenticated, not encrypted. Retain the ID separately.");
                        out.println("Snapshot ID: " + id);
                    }
                } else if (restore) {
                    RecoveryManager.restorePinnedSnapshot(snapshot,target,mac,args[2]);
                    if (json) RecoveryReceipt.write(out,RecoveryReceipt.Action.CONFIG_RESTORE,args[2]);
                    else out.println("Configuration files restored for review. No live files or policies changed.");
                } else {
                    if (!RecoveryManager.verifyPinnedSnapshot(snapshot,mac,args[2])) throw new SecurityException();
                    if (json) RecoveryReceipt.write(out,RecoveryReceipt.Action.CONFIG_VERIFY,args[2]);
                    else out.println("Selected configuration snapshot verified. Freshness and policy approval not checked.");
                }
                return out.checkError() ? 2 : 0;
            }
        } catch (Exception refused) {
            err.println("Configuration recovery refused. Check local terminal, arguments, saved ID, credentials and private files.");
            return 2;
        } finally {
            if (key != null) Arrays.fill(key,(byte)0);
            if (secret != null) Arrays.fill(secret,'\0');
            if (confirm != null) Arrays.fill(confirm,'\0');
        }
    }

    private static Path path(String value) {
        if (value.isBlank() || value.length() > 4096 || value.startsWith("--")
                || value.startsWith("\\\\") || value.startsWith("//")
                || value.chars().anyMatch(Character::isISOControl)) throw new IllegalArgumentException();
        return Path.of(value).toAbsolutePath().normalize();
    }

    private static void requireUnused(Path destination) throws Exception {
        var parent = destination.getParent();
        if (parent == null || !Files.isDirectory(parent,NOFOLLOW_LINKS)
                || !parent.toRealPath().equals(parent.toRealPath(NOFOLLOW_LINKS))
                || !Files.notExists(destination,NOFOLLOW_LINKS)) throw new IllegalArgumentException();
    }
}
