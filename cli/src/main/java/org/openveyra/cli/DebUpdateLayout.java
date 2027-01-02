package org.openveyra.cli;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.TreeMap;
import java.util.regex.Pattern;
import java.util.zip.ZipFile;

/** Compare signed, stopped collectors without loading either application or opening its database. */
record DebUpdateLayout(String engine, List<String> migrations) {
    private static final String MIGRATIONS = "BOOT-INF/classes/db/migration-h2/";
    private static final String DRIVER = "BOOT-INF/lib/h2-";
    private static final Pattern MIGRATION = Pattern.compile("V([1-9][0-9]{0,2})__[a-zA-Z0-9_-]{1,128}\\.sql");

    boolean extendsHistory(DebUpdateLayout prior) {
        return engine.equals(prior.engine) && migrations.size() >= prior.migrations.size()
                && migrations.subList(0, prior.migrations.size()).equals(prior.migrations);
    }

    /** No schema evidence, or a differing embedded H2 engine/migration layout. */
    static final class SchemaUnconfirmed extends SecurityException {
        SchemaUnconfirmed() { super("Interrupted candidate H2 schema unconfirmed"); }
    }

    static void requireUnchangedSchema(String priorHash, String candidateHash, Path priorArchive,
                                       DebUpdateLayout installedCandidate) throws IOException {
        if (installedCandidate == null || priorHash == null || candidateHash == null
                || !priorHash.matches("[a-f0-9]{64}") || !candidateHash.matches("[a-f0-9]{64}"))
            throw new SchemaUnconfirmed();
        // Authenticated identical collector bytes imply identical H2 layout.
        if (priorArchive == null && priorHash.equals(candidateHash)) return;
        if (priorArchive == null) throw new SchemaUnconfirmed();
        // A different application archive is eligible only when its independently
        // retained, authenticated collector proves exact equality (not extension).
        var priorLayout = inspect(priorArchive,priorHash);
        if (!installedCandidate.equals(priorLayout)) throw new SchemaUnconfirmed();
    }

    /** Null means a determinate layout mismatch. IO errors leave the transaction pending. */
    static DebUpdateLayout inspect(Path archive, String signedHash) throws IOException {
        if (signedHash == null || !signedHash.matches("[a-f0-9]{64}")) return null;
        var original = Files.readAttributes(archive,java.nio.file.attribute.BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        if (!original.isRegularFile() || original.size() > 512L * 1024 * 1024) return null;
        try (InputStream stream = Files.newInputStream(archive, LinkOption.NOFOLLOW_LINKS)) {
            if (!signedHash.equals(hash(stream, 512 * 1024 * 1024))) return null;
        }
        String engine = null;
        var scripts = new TreeMap<Integer, String>();
        try (var zip = new ZipFile(archive.toFile())) {
            if (zip.size() > 50000) return null;
            var entries = zip.entries();
            while (entries.hasMoreElements()) {
                var entry = entries.nextElement();
                String name = entry.getName();
                if (entry.isDirectory()) continue;
                if (name.startsWith(DRIVER)) {
                    if (engine != null || !name.substring(DRIVER.length()).matches("[0-9]+(\\.[0-9]+){2}\\.jar"))
                        return null;
                    try (var stream = zip.getInputStream(entry)) {
                        engine = hash(stream, 16 * 1024 * 1024);
                        if (engine == null) return null;
                    }
                } else if (name.startsWith(MIGRATIONS)) {
                    var match = MIGRATION.matcher(name.substring(MIGRATIONS.length()));
                    if (!match.matches() || scripts.size() >= 128) return null;
                    int version = Integer.parseInt(match.group(1));
                    try (var stream = zip.getInputStream(entry)) {
                        String digest = hash(stream, 1024 * 1024);
                        if (digest == null || scripts.putIfAbsent(version, name + ":" + digest) != null)
                            return null;
                    }
                }
            }
        } catch (java.util.zip.ZipException invalid) {
            return null;
        }
        if (engine == null || scripts.isEmpty() || scripts.lastKey() != scripts.size()) return null;
        // The ZIP parser opens the path separately from the first hash. Do not
        // authorize using a layout observed across a changed retained file.
        try (InputStream stream = Files.newInputStream(archive, LinkOption.NOFOLLOW_LINKS)) {
            if (!signedHash.equals(hash(stream,512 * 1024 * 1024))) return null;
        }
        var verified = Files.readAttributes(archive,java.nio.file.attribute.BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        if (!verified.isRegularFile() || original.size() != verified.size()
                || !original.lastModifiedTime().equals(verified.lastModifiedTime())
                || !java.util.Objects.equals(original.fileKey(),verified.fileKey())) return null;
        return new DebUpdateLayout(engine, List.copyOf(scripts.values()));
    }

    private static String hash(InputStream stream, int limit) throws IOException {
        MessageDigest sha;
        try { sha = MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException impossible) { throw new AssertionError(impossible); }
        byte[] buffer = new byte[32768];
        int count, total = 0;
        while ((count = stream.read(buffer)) != -1) {
            total += count;
            if (total > limit) return null;
            sha.update(buffer, 0, count);
        }
        return total == 0 ? null : HexFormat.of().formatHex(sha.digest());
    }
}
