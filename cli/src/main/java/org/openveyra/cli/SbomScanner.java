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
    private static final int MAX_ROOT_BYTES = 128 * 1024 * 1024;
    private static final long MAX_INFLATED_BYTES = 512L * 1024 * 1024;
    private static final long MAX_NESTED_BYTES = 64L * 1024 * 1024;
    private static final long MAX_TOTAL_BYTES = 256L * 1024 * 1024;
    private static final int MAX_METADATA_BYTES = 16 * 1024;
    private static final Pattern COORD_SAFE = Pattern.compile("[A-Za-z0-9_.+-]{1,200}");
    private static final List<String> NESTED_PREFIXES = List.of("BOOT-INF/lib/", "WEB-INF/lib/", "APP-INF/lib/");

    public record Component(String bomRef, String type, String group, String name, String version, String sha256) {}

    /** Header-only inspection; never loads or executes application classes. */
    public record ClassInventory(Map<Integer, Integer> baseMajors, Map<Integer, Integer> previewMajors,
                                 int versionedHeaders, int invalidHeaders) {
        public ClassInventory {
            baseMajors = Map.copyOf(baseMajors);
            previewMajors = Map.copyOf(previewMajors);
        }
    }

    public record Bom(List<Component> components, Map<String, Set<String>> dependencies, List<String> warnings,
                      ClassInventory classInventory) {
        // Preserve the public inventory-only constructor for existing callers.
        public Bom(List<Component> components, Map<String, Set<String>> dependencies, List<String> warnings) {
            this(components, dependencies, warnings, new ClassInventory(Map.of(), Map.of(), 0, 0));
        }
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
        long[] budget = new long[]{0L, 0L, 0L}; // nested count, nested compressed bytes, total inflated bytes
        if (!Files.isRegularFile(jarPath) || Files.size(jarPath) > MAX_ROOT_BYTES)
            throw new IOException("Missing or oversized application archive");
        byte[] raw;
        try (InputStream in = Files.newInputStream(jarPath)) {
            raw = readBounded(in, MAX_ROOT_BYTES);
        }
        if (raw == null) throw new IOException("Application archive exceeds size limit");
        ClassHeaders headers = new ClassHeaders();
        scanZipBytes(raw, jarPath.getFileName().toString(), components, deps, warnings, budget, 0, headers);
        return new Bom(new ArrayList<>(components.values()), deps, warnings, headers.inventory());
    }

    private static List<String> scanZipBytes(
            byte[] zipBytes,
            String displayName,
            Map<String, Component> components,
            Map<String, Set<String>> deps,
            List<String> warnings,
            long[] budget,
            int depth, ClassHeaders headers) throws IOException {
        List<String> ownRefs = new ArrayList<>();
        List<String> nestedRefs = new ArrayList<>();
        if (zipBytes.length < 4 || zipBytes[0] != 'P' || zipBytes[1] != 'K'
                || !((zipBytes[2] == 3 && zipBytes[3] == 4) || (zipBytes[2] == 5 && zipBytes[3] == 6)))
            throw new IOException("Invalid application archive");
        // ZipInputStream may inflate skipped entries while advancing; count those bytes too.
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(zipBytes)) {
            @Override public int read(byte[] b, int off, int len) throws IOException {
                int n = super.read(b, off, len);
                if (n > 0 && (budget[2] += n) > MAX_INFLATED_BYTES)
                    throw new IOException("Application archive expansion limit exceeded");
                return n;
            }
        }) {
            ZipEntry entry;
            int entries = 0;
            while ((entry = zis.getNextEntry()) != null) {
                if (++entries > 100_000) {
                    throw new IllegalArgumentException("Archive entry limit exceeded");
                }
                String name = entry.getName();
                if (!entry.isDirectory() && name.endsWith(".class")) {
                    headers.inspect(name, zis);
                } else if (name.startsWith("META-INF/maven/") && name.endsWith("/pom.properties")) {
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
                    } else {
                        warnings.add("Unrecognized Maven metadata");
                    }
                } else if (name.endsWith(".jar") && isNestedLib(name)) {
                    if (depth >= MAX_DEPTH) {
                        warnings.add("Nested archive depth limit reached");
                        continue;
                    }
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
                    nestedRefs.addAll(scanZipBytes(nested, childName, components, deps, warnings, budget, depth + 1, headers));
                }
            }
        }
        if (ownRefs.isEmpty()) {
            String sha = sha256Hex(zipBytes);
            String ref = "urn:sha256:" + sha;
            components.putIfAbsent(ref, new Component(ref, "file", null, displayName, null, sha));
            ownRefs.add(ref);
            warnings.add("Archive lacks recognized Maven coordinates");
        }
        if (!nestedRefs.isEmpty()) {
            deps.computeIfAbsent(ownRefs.get(0), k -> new TreeSet<>()).addAll(nestedRefs);
        }
        return ownRefs;
    }

    private static final class ClassHeaders {
        final Map<Integer, Integer> base = new java.util.TreeMap<>();
        final Map<Integer, Integer> preview = new java.util.TreeMap<>();
        int versioned, invalid;

        void inspect(String name, InputStream in) throws IOException {
            // Only eight bytes of each class header are interpreted. ZipInputStream
            // still accounts all expanded bytes against the existing shared budget.
            byte[] h = in.readNBytes(8);
            if (h.length != 8 || (h[0] & 255) != 0xca || (h[1] & 255) != 0xfe
                    || (h[2] & 255) != 0xba || (h[3] & 255) != 0xbe) {
                invalid++;
                return;
            }
            int minor = (h[4] & 255) * 256 + (h[5] & 255);
            int major = (h[6] & 255) * 256 + (h[7] & 255);
            if (major < 45 || major >= 56 && minor != 0 && minor != 65535) { invalid++; return; }
            // Version-selected and module descriptor entries are reviewed separately.
            // A class header cannot establish actual class loading on the target JVM.
            if (name.startsWith("META-INF/versions/") || name.endsWith("/module-info.class")
                    || "module-info.class".equals(name)) {
                versioned++;
                return;
            }
            base.merge(major, 1, Integer::sum);
            if (minor == 65535) preview.merge(major, 1, Integer::sum);
        }

        ClassInventory inventory() { return new ClassInventory(base, preview, versioned, invalid); }
    }

    /** Orders supported Maven numeric and standard qualifier forms; rejects ambiguous forms. */
    public static int compareVersions(String left, String right) {
        return OsvVersionOrder.maven(left, right);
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

    static String esc(String s) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') out.append('\\').append(c);
            else if (c < 32) out.append(String.format(java.util.Locale.ROOT, "\\u%04x", (int)c));
            else out.append(c);
        }
        return out.toString();
    }
}
