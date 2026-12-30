package org.openveyra.cli;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Pure Java CycloneDX 1.5 SBOM generator supporting bounded nested JAR inspection
 * (BOOT-INF/lib, WEB-INF/lib, APP-INF/lib) and Maven/SemVer version comparison.
 * Eliminates Python runtime dependency for standalone installers.
 */
public final class SbomScanner {
    private static final int MAX_DEPTH = 2;
    private static final int MAX_NESTED_COUNT = 512;
    private static final long MAX_NESTED_BYTES = 64L * 1024 * 1024;
    private static final long MAX_TOTAL_BYTES = 256L * 1024 * 1024;
    private static final int MAX_METADATA_BYTES = 16 * 1024;
    private static final Pattern COORD_SAFE = Pattern.compile("[A-Za-z0-9_.+-]{1,200}");
    private static final List<String> NESTED_PREFIXES = List.of("BOOT-INF/lib/", "WEB-INF/lib/", "APP-INF/lib/");

    public record Component(String bomRef, String type, String group, String name, String version, String sha256) {}

    public record Bom(List<Component> components, Map<String, Set<String>> dependencies, List<String> warnings) {
        public String toCycloneDxJson() {
            StringBuilder sb = new StringBuilder();
            sb.append("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"version\":1,\"components\":[");
            for (int i = 0; i < components.size(); i++) {
                if (i > 0) sb.append(',');
                Component c = components.get(i);
                sb.append("{\"type\":\"").append(esc(c.type()))
                        .append("\",\"bom-ref\":\"").append(esc(c.bomRef())).append("\"");
                if (c.group() != null) {
                    sb.append(",\"group\":\"").append(esc(c.group()))
                            .append("\",\"name\":\"").append(esc(c.name()))
                            .append("\",\"version\":\"").append(esc(c.version()))
                            .append("\",\"purl\":\"").append(esc(c.bomRef())).append("\"");
                } else {
                    sb.append(",\"name\":\"").append(esc(c.name()))
                            .append("\",\"hashes\":[{\"alg\":\"SHA-256\",\"content\":\"").append(esc(c.sha256())).append("\"}]");
                }
                sb.append('}');
            }
            sb.append(']');
            if (!dependencies.isEmpty()) {
                sb.append(",\"dependencies\":[");
                int idx = 0;
                for (Map.Entry<String, Set<String>> e : dependencies.entrySet()) {
                    if (idx++ > 0) sb.append(',');
                    sb.append("{\"ref\":\"").append(esc(e.getKey())).append("\",\"dependsOn\":[");
                    int j = 0;
                    for (String child : e.getValue()) {
                        if (j++ > 0) sb.append(',');
                        sb.append('"').append(esc(child)).append('"');
                    }
                    sb.append("]}");
                }
                sb.append(']');
            }
            sb.append('}');
            return sb.toString();
        }
    }

    private SbomScanner() {}

    public static Bom scanJar(Path jarPath) throws IOException {
        Map<String, Component> components = new LinkedHashMap<>();
        Map<String, Set<String>> deps = new LinkedHashMap<>();
        List<String> warnings = new ArrayList<>();
        long[] budget = new long[]{0L, 0L}; // [count, bytes]
        byte[] raw = Files.readAllBytes(jarPath);
        scanZipBytes(raw, jarPath.getFileName().toString(), components, deps, warnings, budget, 0);
        return new Bom(new ArrayList<>(components.values()), deps, warnings);
    }

    private static List<String> scanZipBytes(
            byte[] zipBytes,
            String displayName,
            Map<String, Component> components,
            Map<String, Set<String>> deps,
            List<String> warnings,
            long[] budget,
            int depth) throws IOException {
        List<String> ownRefs = new ArrayList<>();
        List<String> nestedRefs = new ArrayList<>();
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(zipBytes))) {
            ZipEntry entry;
            int entries = 0;
            while ((entry = zis.getNextEntry()) != null) {
                if (++entries > 100_000) {
                    throw new IllegalArgumentException("Archive entry limit exceeded");
                }
                String name = entry.getName();
                if (name.startsWith("META-INF/maven/") && name.endsWith("/pom.properties")) {
                    byte[] meta = readBounded(zis, MAX_METADATA_BYTES);
                    if (meta == null) {
                        warnings.add("Skipped oversized Maven metadata: " + name);
                        continue;
                    }
                    Properties props = new Properties();
                    props.load(new ByteArrayInputStream(meta));
                    String g = props.getProperty("groupId", "").trim();
                    String a = props.getProperty("artifactId", "").trim();
                    String v = props.getProperty("version", "").trim();
                    if (COORD_SAFE.matcher(g).matches() && COORD_SAFE.matcher(a).matches() && COORD_SAFE.matcher(v).matches()) {
                        String purl = "pkg:maven/" + g + "/" + a + "@" + v;
                        components.putIfAbsent(purl, new Component(purl, "library", g, a, v, null));
                        ownRefs.add(purl);
                    }
                } else if (depth < MAX_DEPTH && name.endsWith(".jar") && isNestedLib(name)) {
                    if (budget[0] >= MAX_NESTED_COUNT || budget[1] >= MAX_TOTAL_BYTES) {
                        warnings.add("Nested archive budget reached");
                        continue;
                    }
                    byte[] nested = readBounded(zis, (int) Math.min(MAX_NESTED_BYTES, MAX_TOTAL_BYTES - budget[1]));
                    if (nested == null) {
                        warnings.add("Skipped oversized nested archive: " + name);
                        continue;
                    }
                    budget[0]++;
                    budget[1] += nested.length;
                    String childName = Path.of(name).getFileName().toString();
                    nestedRefs.addAll(scanZipBytes(nested, childName, components, deps, warnings, budget, depth + 1));
                }
            }
        }
        if (ownRefs.isEmpty()) {
            String sha = sha256Hex(zipBytes);
            String ref = "urn:sha256:" + sha;
            components.putIfAbsent(ref, new Component(ref, "file", null, displayName, null, sha));
            ownRefs.add(ref);
        }
        if (!nestedRefs.isEmpty()) {
            deps.computeIfAbsent(ownRefs.get(0), k -> new TreeSet<>()).addAll(nestedRefs);
        }
        return ownRefs;
    }

    /** Maven/SemVer-compatible numeric/qualifier comparator returning -1, 0, or 1. */
    public static int compareVersions(String left, String right) {
        String[] lp = left.toLowerCase().split("[._-]");
        String[] rp = right.toLowerCase().split("[._-]");
        int max = Math.max(lp.length, rp.length);
        for (int i = 0; i < max; i++) {
            String a = i < lp.length ? lp[i] : "0";
            String b = i < rp.length ? rp[i] : "0";
            boolean aNum = a.chars().allMatch(Character::isDigit);
            boolean bNum = b.chars().allMatch(Character::isDigit);
            if (aNum && bNum) {
                int cmp = Integer.compare(Integer.parseInt(a), Integer.parseInt(b));
                if (cmp != 0) return cmp;
            } else {
                int cmp = Integer.compare(qualifierRank(a), qualifierRank(b));
                if (cmp != 0) return cmp;
                cmp = a.compareTo(b);
                if (cmp != 0) return cmp;
            }
        }
        return 0;
    }

    private static int qualifierRank(String token) {
        if (token.startsWith("alpha") || token.equals("a")) return 0;
        if (token.startsWith("beta") || token.equals("b")) return 1;
        if (token.startsWith("milestone") || token.equals("m")) return 2;
        if (token.startsWith("rc") || token.startsWith("cr")) return 3;
        if (token.equals("snapshot")) return 4;
        if (token.equals("0") || token.equals("ga") || token.equals("final") || token.equals("release")) return 5;
        if (token.startsWith("sp")) return 6;
        return 5;
    }

    private static boolean isNestedLib(String name) {
        for (String prefix : NESTED_PREFIXES) {
            if (name.startsWith(prefix)) return true;
        }
        return false;
    }

    private static byte[] readBounded(InputStream in, int maxBytes) throws IOException {
        byte[] data = in.readNBytes(maxBytes + 1);
        return data.length > maxBytes ? null : data;
    }

    private static String sha256Hex(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String esc(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
