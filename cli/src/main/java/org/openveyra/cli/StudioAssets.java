package org.openveyra.cli;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.regex.Pattern;
import java.util.zip.ZipFile;

/** Layout check for the generated Angular entry page, not a general HTML parser or signature check. */
enum StudioAssets {
    MISSING, INCOMPLETE, READY;

    private static final int MAX_INDEX = 64 * 1024;
    private static final Pattern TAG = Pattern.compile("<(script|link)\\b[^>]*>");
    private static final Pattern SRC = Pattern.compile("\\ssrc=\"([A-Za-z0-9_-]{1,128}\\.js)\"");
    private static final Pattern HREF = Pattern.compile("\\shref=\"([A-Za-z0-9_-]{1,128}\\.(?:js|css))\"");

    static StudioAssets inspect(Path base) {
        try {
            Path root = base.toRealPath();
            // Prefer the installed server's archive. Never fill gaps using a different copy.
            for (String jar : List.of("bin/openveyra-enterprise.jar", "app/openveyra-enterprise.jar", "openveyra-enterprise.jar")) {
                Path path = root.resolve(jar);
                if (Files.notExists(path)) continue;
                if (!regular(path)) return MISSING;
                try (ZipFile zip = new ZipFile(path.toFile())) {
                    for (String prefix : List.of("BOOT-INF/classes/web/console/", "web/console/")) {
                        var entry = zip.getEntry(prefix + "index.html");
                        if (entry == null) continue;
                        if (entry.isDirectory() || entry.getSize() <= 0) return MISSING;
                        try (InputStream in = zip.getInputStream(entry)) {
                            return inspectIndex(in, name -> {
                                var file = zip.getEntry(prefix + name);
                                return file != null && !file.isDirectory() && file.getSize() > 0;
                            });
                        }
                    }
                    return MISSING;
                }
            }
            Path folder = root.resolve("web/console");
            Path page = folder.resolve("index.html");
            if (!regular(page)) return MISSING;
            try (InputStream in = Files.newInputStream(page)) {
                return inspectIndex(in, name -> regular(folder.resolve(name)));
            }
        } catch (IOException | SecurityException | IllegalArgumentException refused) {
            return MISSING;
        }
    }

    private static boolean regular(Path path) {
        try {
            return Files.isRegularFile(path) && path.toRealPath().equals(path)
                    && Files.isReadable(path) && Files.size(path) > 0;
        } catch (IOException | SecurityException refused) {
            return false;
        }
    }

    private static StudioAssets inspectIndex(InputStream in, java.util.function.Predicate<String> exists)
            throws IOException {
        byte[] bytes = in.readNBytes(MAX_INDEX + 1);
        if (bytes.length > MAX_INDEX) return INCOMPLETE;
        var tags = TAG.matcher(new String(bytes, StandardCharsets.UTF_8));
        boolean main = false, styles = false;
        int count = 0;
        while (tags.find()) {
            if (++count > 128) return INCOMPLETE;
            String tag = tags.group();
            boolean script = tags.group(1).equals("script");
            boolean stylesheet = tag.contains("rel=\"stylesheet\"");
            if (!script && !stylesheet && !tag.contains("rel=\"modulepreload\"")) continue;
            var ref = (script ? SRC : HREF).matcher(tag);
            if (!ref.find()) return INCOMPLETE;
            String name = ref.group(1);
            if (ref.find() || stylesheet != name.endsWith(".css") || !exists.test(name)) return INCOMPLETE;
            if (script && (name.startsWith("main-") || name.equals("main.js"))) main = true;
            if (stylesheet) styles = true;
        }
        return main && styles ? READY : INCOMPLETE;
    }
}
