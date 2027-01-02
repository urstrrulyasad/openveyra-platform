package org.openveyra.collector;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.security.FileVaultStore;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class AiProfileStatusTest {
    @TempDir Path home;

    private String run(int expected, Map<String,String> env, String... args) {
        var out = new ByteArrayOutputStream();
        var err = new ByteArrayOutputStream();
        assertEquals(expected, LocalAiCommand.run(args, home.resolve("ai"),
                label -> fail("Unexpected prompt"), env, new PrintStream(out), new PrintStream(err)));
        assertEquals(expected == 0, err.size() == 0);
        if (expected != 0) assertEquals(0, out.size());
        for (String hidden : new String[]{home.toString(), "private-value", "private-host"}) {
            assertFalse(out.toString().contains(hidden));
            assertFalse(err.toString().contains(hidden));
        }
        return out.toString();
    }

    private Path fixture(String name) throws Exception {
        Path file = Files.writeString(home.resolve("ai/ollama").resolve(name), "private-value");
        FileVaultStore.restrictOwnerOnly(file);
        return file;
    }

    private void state(String expected) throws Exception {
        var json = new ObjectMapper().readTree(run(0, Map.of(), "status", "ollama", "--json"));
        assertEquals(5, json.size());
        assertEquals(1, json.path("schemaVersion").asInt());
        assertEquals("openveyra-ai-status", json.path("kind").asText());
        assertEquals("ollama", json.path("provider").asText());
        assertEquals(expected, json.path("state").asText());
        assertFalse(json.path("guidance").asText().isBlank());
    }

    private void directoryState(String state, String directory) throws Exception {
        var json = new ObjectMapper().readTree(run(0, Map.of(), "status", "ollama", "--directory-state", "--json"));
        assertEquals(6, json.size());
        assertEquals(1, json.path("schemaVersion").asInt());
        assertEquals("openveyra-ai-directory-status", json.path("kind").asText());
        assertEquals("ollama", json.path("provider").asText());
        assertEquals(state, json.path("state").asText());
        assertEquals(directory, json.path("directoryState").asText());
    }

    @Test void distinguishesWhollyMissingFromExistingWithoutMutating() throws Exception {
        Path root = home.resolve("ai");
        directoryState("ABSENT", "MISSING");
        assertFalse(Files.exists(root));
        Files.createDirectory(root);
        directoryState("ABSENT", "MISSING");
        Path publication = Files.writeString(root.resolve(".ollama.openveyra-publishing"), "private-value");
        directoryState("BUSY_OR_INTERRUPTED", "MISSING");
        assertEquals("private-value", Files.readString(publication));
        Files.delete(publication);
        Path provider = Files.createDirectory(root.resolve("ollama"));
        directoryState("ABSENT", "PRESENT");
        state("ABSENT"); // old five-field contract remains unchanged
        try (var files = Files.list(provider)) { assertEquals(0, files.count()); }
        Path other = fixture("private-host");
        directoryState("ABSENT", "PRESENT");
        assertEquals("private-value", Files.readString(other));
        fixture("master.key");
        directoryState("INCOMPLETE", "PRESENT");
        fixture("profile.vault");
        directoryState("PRESENT_UNVERIFIED", "PRESENT");
        fixture("configuring");
        directoryState("BUSY_OR_INTERRUPTED", "PRESENT");
    }

    @Test void keyCreationOrRewrapMarkerIsNeverReportedIdle() throws Exception {
        Path directory = Files.createDirectories(home.resolve("ai/ollama"));
        Path marker = fixture("master.key.creating");
        directoryState("BUSY_OR_INTERRUPTED","PRESENT");
        state("BUSY_OR_INTERRUPTED");
        Path key = fixture("master.key"), vault = fixture("profile.vault");
        directoryState("BUSY_OR_INTERRUPTED","PRESENT");
        state("BUSY_OR_INTERRUPTED");
        for (Path file : new Path[]{key,vault,marker}) assertEquals("private-value",Files.readString(file));
        assertTrue(Files.exists(marker));
        Files.delete(marker); // Only this isolated synthetic fixture's marker.
        directoryState("PRESENT_UNVERIFIED","PRESENT");
        assertEquals("private-value",Files.readString(key));
        assertEquals("private-value",Files.readString(vault));
    }

    @Test void detailedStatusRetainsPolicyAndFailsClosed() throws Exception {
        run(2, Map.of(), "status", "ollama", "--directory-state");
        run(2, Map.of(), "status", "ollama", "--json", "--directory-state");
        run(2, Map.of(), "status", "openai", "--directory-state", "--json");
        run(2, Map.of("OPENVEYRA_AI_KILL_SWITCH","true"), "status", "ollama", "--directory-state", "--json");
        Path root = Files.writeString(home.resolve("ai"), "private-value");
        run(2, Map.of(), "status", "ollama", "--directory-state", "--json");
        Files.delete(root);
        Files.createDirectory(root);
        Files.writeString(root.resolve("ollama"), "private-value");
        run(2, Map.of(), "status", "ollama", "--directory-state", "--json");
    }

    @Test void reportsMetadataWithoutOpeningOrRepairing() throws Exception {
        state("ABSENT");
        assertFalse(Files.exists(home.resolve("ai")));
        Files.createDirectories(home.resolve("ai/ollama"));
        Path key = fixture("master.key");
        state("INCOMPLETE");
        Path vault = fixture("profile.vault");
        state("PRESENT_UNVERIFIED"); // intentionally invalid file contents
        Path marker = fixture("configuring");
        state("BUSY_OR_INTERRUPTED");
        assertTrue(run(0, Map.of(), "status", "ollama").contains("running writer"));
        for (Path file : new Path[]{marker, key, vault}) assertEquals("private-value", Files.readString(file));
        Files.delete(marker);
        Files.delete(key);
        state("INCOMPLETE");
        assertFalse(Files.exists(key));
    }

    @Test void rejectsExtraArgumentsUnknownProvidersAndPolicyViolations() {
        run(2, Map.of(), "status", "../private-value");
        run(2, Map.of(), "status", "ollama", "--host", "private-host");
        run(2, Map.of(), "status", "ollama", "--allow-external");
        run(2, Map.of("OPENVEYRA_AI_KILL_SWITCH", "invalid"), "status", "ollama");
        run(2, Map.of(), "status", "openai");
        run(0, Map.of("OPENVEYRA_BANKING_MODE", "false"), "status", "azure-openai");
        assertFalse(Files.exists(home.resolve("ai")));
    }

    @Test void refusesNonRegularFilesAndUnsafePermissions() throws Exception {
        Path directory = Files.createDirectories(home.resolve("ai/ollama"));
        Files.createDirectory(directory.resolve("profile.vault"));
        run(2, Map.of(), "status", "ollama", "--json");
        Files.delete(directory.resolve("profile.vault"));
        Files.createDirectory(directory.resolve("master.key.creating"));
        run(2,Map.of(),"status","ollama","--directory-state","--json");
        Files.delete(directory.resolve("master.key.creating"));
        if (Files.getFileStore(directory).supportsFileAttributeView("posix")) {
            Files.setPosixFilePermissions(fixture("master.key"),
                    java.nio.file.attribute.PosixFilePermissions.fromString("rw-r--r--"));
            run(2, Map.of(), "status", "ollama", "--json");
        }
    }

    @Test void rejectsLinksAtDirectoryAndFileBoundaries() throws Exception {
        Path root = home.resolve("ai");
        Path target = Files.createDirectory(home.resolve("private-value"));
        try {
            Files.createSymbolicLink(root, target);
        } catch (UnsupportedOperationException | java.nio.file.FileSystemException e) {
            org.junit.jupiter.api.Assumptions.abort("Symlinks unavailable");
        }
        run(2, Map.of(), "status", "ollama");
        run(2, Map.of(), "status", "ollama", "--directory-state", "--json");
        Files.delete(root);
        Path dir = Files.createDirectories(root.resolve("ollama"));
        Files.delete(dir);
        Files.createSymbolicLink(dir, target.resolve("absent"));
        run(2, Map.of(), "status", "ollama", "--directory-state", "--json");
        Files.delete(dir);
        Files.createDirectory(dir);
        for (String name : new String[]{"master.key", "profile.vault", "configuring", "master.key.creating"}) {
            Path link = Files.createSymbolicLink(dir.resolve(name), target.resolve("absent"));
            run(2, Map.of(), "status", "ollama", "--json");
            run(2, Map.of(), "status", "ollama", "--directory-state", "--json");
            Files.delete(link);
        }
    }
}
