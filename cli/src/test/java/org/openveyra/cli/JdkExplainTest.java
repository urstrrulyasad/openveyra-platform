package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class JdkExplainTest {
    @TempDir Path temp;

    private void metadata(String folder, String version) throws Exception {
        Path home = Files.createDirectories(temp.resolve("jdks").resolve(folder).resolve("app-jdk"));
        Files.writeString(home.resolve("release"), "JAVA_VERSION=\"" + version + "\"\n");
        Files.createDirectories(home.resolve("bin"));
        String name = System.getProperty("os.name").startsWith("Windows") ? "java.exe" : "java";
        Files.writeString(home.resolve("bin").resolve(name), "metadata fixture only");
    }

    @Test void explainsPinPrecedenceAndDoesNotConsumeAnUnusableRollback() throws Exception {
        var manager = new JdkManager(temp.resolve("state"));
        var roots = List.of(temp.resolve("jdks"));
        Path project = Files.createDirectories(temp.resolve("project"));
        assertEquals("BUILT_IN", manager.explain(project, roots).source());
        assertEquals("MISSING", manager.explain(project, roots).resolution());
        metadata("jdk17", "17.0.10");
        assertEquals("17.0.10", manager.selectInstalled("17", roots));
        assertEquals("USER_DEFAULT", manager.explain(project, roots).source());
        assertThrows(IllegalStateException.class, () -> manager.rollbackInstalled(roots));
        assertEquals("17.0.10", manager.readActiveDefault());
        metadata("jdk21", "21.0.5");
        assertEquals("21", manager.rollbackInstalled(roots));
        assertEquals("21", manager.readActiveDefault());
        assertThrows(IllegalStateException.class, () -> manager.rollbackInstalled(roots));
        metadata("jdk17-second", "17.0.11");
        assertThrows(IllegalStateException.class, () -> manager.selectInstalled("17", roots));
        assertEquals("21", manager.readActiveDefault());
        manager.pinProject(project,"17");
        var result = manager.explain(project.resolve("module"),roots);
        assertEquals("PROJECT_PIN", result.source());
        assertEquals(project.resolve(JdkManager.PROJECT_PIN_FILE), result.pin());
        assertEquals("AMBIGUOUS", result.resolution());
        assertEquals(2, result.candidates().size());
        manager.pinProject(project,"17.0.11");
        assertEquals("UNIQUE", manager.explain(project, roots).resolution());
    }
}
