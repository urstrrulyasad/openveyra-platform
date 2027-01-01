package org.openveyra.security;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/** Dependency-free cross-process regression exercised by JUnit and the standalone Java smoke. */
public final class AntiRollbackStoreSmoke {
    private static void require(boolean condition) {
        if (!condition) throw new AssertionError("Anti-rollback state invariant failed");
    }

    private static void refused(Checked action) throws Exception {
        try { action.run(); }
        catch (java.io.IOException | SecurityException | IllegalArgumentException expected) { return; }
        throw new AssertionError("Unsafe state operation succeeded");
    }

    @FunctionalInterface private interface Checked { void run() throws Exception; }

    public static void exercise(Path temp) throws Exception {
        Path state = temp.resolve("protected-state");
        refused(() -> new PersistentAntiRollbackStore(state));
        require(!Files.exists(state));
        var a = PersistentAntiRollbackStore.initialize(state, 1);
        var b = new PersistentAntiRollbackStore(state);
        refused(() -> PersistentAntiRollbackStore.initialize(state, 0));
        a.advanceSequence(9);
        require(b.currentSequence() == 9);
        refused(() -> b.advanceSequence(3));
        b.revokeKey("retired");
        require(a.snapshot().revokedKeys().equals(Set.of("retired")));
        refused(() -> a.revokeKey("bad\nseq=0"));
        require(a.currentSequence() == 9);

        // Multiple independent JVMs all start with the same state, then contend on its permanent lock.
        String java = Path.of(System.getProperty("java.home"), "bin",
                System.getProperty("os.name").startsWith("Windows") ? "java.exe" : "java").toString();
        String cp = Path.of(AntiRollbackStoreSmoke.class.getProtectionDomain().getCodeSource().getLocation().toURI())
                + System.getProperty("path.separator")
                + Path.of(PersistentAntiRollbackStore.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        List<Process> children = new ArrayList<>();
        try {
            for (int i = 0; i < 8; i++) {
                children.add(new ProcessBuilder(java, "-cp", cp, AntiRollbackStoreSmoke.class.getName(),
                        "child", state.toString(), "key-" + i, Integer.toString(10 + i))
                        .inheritIO().start());
            }
            for (Process child : children) require(child.waitFor(45, TimeUnit.SECONDS) && child.exitValue() == 0);
        } finally {
            for (Process child : children) if (child.isAlive()) child.destroyForcibly();
        }
        var snapshot = a.snapshot();
        require(snapshot.sequence() == 17 && snapshot.revokedKeys().size() == 9);
        for (int i = 0; i < 8; i++) require(snapshot.revokedKeys().contains("key-" + i));
        require(snapshot.equals(PersistentAntiRollbackStore.readSnapshot(state)));

        // Externally provisioned snapshots are strict and bounded; the CLI shares this parser.
        Path malformed = temp.resolve("invalid-state");
        for (String bad : List.of("", "revoked=key\n", "seq=-1\n", "seq=1\nseq=0\n",
                "seq=1\nrevoked=key\nrevoked=key\n", "seq=01\n", "seq=1\nunknown=bad\n",
                "seq=1\n\n", "seq=9223372036854775808\n", "seq=1\nrevoked=ä\n", "seq=1\rseq=0\n",
                "seq=1\n" + "x".repeat(65536))) {
            Files.writeString(malformed, bad);
            refused(() -> PersistentAntiRollbackStore.readSnapshot(malformed));
        }
        Files.writeString(malformed, "seq=2\r\nrevoked=retired\r\n");
        require(PersistentAntiRollbackStore.readSnapshot(malformed).sequence() == 2);

        // A rejected persistence attempt never changes disk or a cached in-memory sequence.
        Path full = temp.resolve("full-state");
        var limited = PersistentAntiRollbackStore.initialize(full, 20);
        StringBuilder rows = new StringBuilder("seq=20\n");
        for (int i = 0; ; i++) {
            String row = "revoked=" + String.format("%064d", i) + "\n";
            if (rows.length() + row.length() > 65536) break;
            rows.append(row);
        }
        Files.writeString(full, rows);
        var before = limited.snapshot();
        refused(() -> limited.revokeKey("z".repeat(64)));
        require(limited.snapshot().equals(before) && Files.readString(full).equals(rows.toString()));
        Files.writeString(full, "seq=invalid\n");
        refused(() -> limited.advanceSequence(21));
        require(Files.readString(full).equals("seq=invalid\n"));

        // A lost or damaged state is never silently rebuilt or reset by an existing handle.
        Files.delete(state);
        refused(a::snapshot);
        refused(() -> a.advanceSequence(100));
        refused(() -> PersistentAntiRollbackStore.initialize(state, 0));
        require(!Files.exists(state));

        // A lock marker is never silently re-created by an already initialized store either.
        Path another = temp.resolve("another-state");
        var c = PersistentAntiRollbackStore.initialize(another, 7);
        Files.delete(temp.resolve(".another-state.lock"));
        refused(c::snapshot);
        refused(() -> c.advanceSequence(8));
        require(PersistentAntiRollbackStore.readSnapshot(another).sequence() == 7);
        System.out.println("Anti-rollback: eight process writers, strict parsing, loss and replay refusals passed");
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 4 && args[0].equals("child")) {
            var store = new PersistentAntiRollbackStore(Path.of(args[1]));
            store.revokeKey(args[2]);
            try { store.advanceSequence(Long.parseLong(args[3])); }
            catch (SecurityException e) {
                // A higher concurrent commit can legitimately make this advance stale.
                if (store.currentSequence() < Long.parseLong(args[3])) throw e;
            }
        } else {
            exercise(Path.of(args[0]));
        }
    }
}
