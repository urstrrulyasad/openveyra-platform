package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

class StudioAssetsTest {
    @TempDir Path base;
    static final String INDEX = """
            <link rel="stylesheet" href="styles-AB.css">
            <link rel="modulepreload" href="chunk-CD.js">
            <script src="main-EF.js" type="module"></script>
            """;
    static final List<String> FILES = List.of("styles-AB.css","chunk-CD.js","main-EF.js");

    @Test void eachStartupFileMustBeInTheSameArchive() throws Exception {
        Path jar = Files.createDirectories(base.resolve("bin")).resolve("openveyra-enterprise.jar");
        Path loose = Files.createDirectories(base.resolve("web/console"));
        Files.writeString(loose.resolve("index.html"), INDEX);
        for (String name : FILES) Files.writeString(loose.resolve(name), "fixture");
        assertEquals(StudioAssets.READY, StudioAssets.inspect(base));
        for (String prefix : List.of("BOOT-INF/classes/web/console/", "web/console/")) {
            for (String omitted : List.of("", "styles-AB.css", "chunk-CD.js", "main-EF.js")) {
                try (var zip = new ZipOutputStream(Files.newOutputStream(jar))) {
                    zip.putNextEntry(new ZipEntry(prefix + "index.html"));
                    zip.write(INDEX.getBytes(StandardCharsets.UTF_8));
                    for (String name : FILES) {
                        if (name.equals(omitted)) continue;
                        zip.putNextEntry(new ZipEntry(prefix + name));
                        zip.write(42);
                    }
                }
                assertEquals(omitted.isEmpty() ? StudioAssets.READY : StudioAssets.INCOMPLETE,
                        StudioAssets.inspect(base), prefix + omitted);
                assertTrue(OpenVeyraCli.studioBundled(base), "maintenance must not require all assets");
            }
        }
    }

    @Test void rejectEmptyFilesInvalidReferencesAndOversizedPage() throws Exception {
        Path loose = Files.createDirectories(base.resolve("web/console"));
        Path index = loose.resolve("index.html");
        Files.writeString(index, INDEX);
        for (String name : FILES) Files.writeString(loose.resolve(name), "fixture");
        Files.writeString(loose.resolve("main-EF.js"), "");
        assertEquals(StudioAssets.INCOMPLETE, StudioAssets.inspect(base));
        Files.writeString(loose.resolve("main-EF.js"), "fixture");
        for (String invalid : List.of("<html>no scripts</html>", INDEX + " ".repeat(65536),
                INDEX.replace("chunk-CD.js","../chunk-CD.js"), INDEX.replace("styles-AB.css","https://example.invalid/a.css"),
                INDEX.replace("main-EF.js","chunk-CD.js"))) {
            Files.writeString(index, invalid);
            assertEquals(StudioAssets.INCOMPLETE, StudioAssets.inspect(base));
        }
    }
}
