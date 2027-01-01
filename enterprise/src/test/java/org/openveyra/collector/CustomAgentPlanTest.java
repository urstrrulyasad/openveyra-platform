package org.openveyra.collector;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.agents.CommunityDiagnostics;
import org.openveyra.flow.DiagnosticSchedule;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class CustomAgentPlanTest {
    @TempDir Path temp;
    static final String EXAMPLE = """
            {"format":"openveyra.custom-agent.v1","name":"Heap Watch","mode":"parallel",
             "steps":["jvm-diagnostic","memory-analysis"],"maxSteps":2,
             "maxSamples":2,"capability":"telemetry.read"}
            """;
    private final String id = UUID.randomUUID().toString();
    private final ByteArrayOutputStream log = new ByteArrayOutputStream();

    private int command(String... args) {
        var out = new PrintStream(log);
        return LocalFlowCommand.run(args, temp.resolve("schedules"), Clock.systemUTC(),
                label -> fail("No token prompt expected"), out, out);
    }

    @Test void reviewWithoutStateThenImportUnderLocalNamePaused() throws Exception {
        String file = Files.writeString(temp.resolve("plan.json"), EXAMPLE).toString();
        assertEquals(0, command("validate-agent", file));
        assertTrue(log.toString().contains("Heap Watch"));
        assertTrue(log.toString().contains("jvm-diagnostic,memory-analysis"));
        assertFalse(Files.exists(temp.resolve("schedules")));
        assertEquals(0, command("import-agent", "nightly", id, "15", file));
        assertEquals(2, command("import-agent", "nightly", id, "20", file));
        var schedule = new DiagnosticSchedule(temp.resolve("schedules"), Clock.systemUTC());
        var item = schedule.list().get(0);
        assertTrue(item.paused());
        assertEquals(id, item.instanceId().toString());
        assertEquals("nightly", item.name());
        assertEquals(15, item.intervalMinutes());
        assertEquals(CommunityDiagnostics.Mode.PARALLEL, item.mode());
        assertEquals(List.of("jvm-diagnostic", "memory-analysis"), item.primary());
        assertTrue(schedule.tick((ignored, steps, mode) -> fail("Must be paused")).isEmpty());
    }

    @Test void rejectAmbiguousAuthorityAndInvalidBudgetsBeforePrompting() throws Exception {
        for (String bad : List.of(
                EXAMPLE.replace("Heap Watch", "Heap Watch "),
                EXAMPLE.replace("Heap Watch", "bad/name"),
                EXAMPLE.replace("Heap Watch", "\\u0041"),
                EXAMPLE.replace("custom-agent.v1", "custom-agent.v2"),
                EXAMPLE.replace("telemetry.read", "file.read"),
                EXAMPLE.replace("parallel", "random"),
                EXAMPLE.replace("jvm-diagnostic", "all"),
                EXAMPLE.replace("jvm-diagnostic", "java-migration"),
                EXAMPLE.replace("jvm-diagnostic", "memory-analysis"),
                EXAMPLE.replace("jvm-diagnostic", "jvm-diagnostic,gc-analysis"),
                EXAMPLE.replace("\"maxSteps\":2", "\"maxSteps\":1"),
                EXAMPLE.replace("\"maxSteps\":2", "\"maxSteps\":7"),
                EXAMPLE.replace("\"maxSteps\":2", "\"maxSteps\":2.0"),
                EXAMPLE.replace("\"maxSamples\":2", "\"maxSamples\":3"),
                EXAMPLE.replace("\"maxSamples\":2", "\"maxSamples\":2e0"),
                EXAMPLE.replace("{", "{\"name\":\"other\","),
                EXAMPLE.replace("{", "{\"secret\":\"not-logged\","),
                EXAMPLE.replace("{", "{\"url\":\"http://localhost\","),
                EXAMPLE + "{}", "\ufeff" + EXAMPLE, EXAMPLE + " ".repeat(4096))) {
            String path = Files.writeString(temp.resolve("bad.json"), bad).toString();
            assertEquals(2, command("run-agent", path, id, "5000"));
            assertEquals(2, command("import-agent", "x", id, "1", path));
        }
        assertFalse(Files.exists(temp.resolve("schedules")));
        assertFalse(log.toString().contains("not-logged"));
    }

    @Test void runRequiresExplicitTargetAndInteractiveSecret() throws Exception {
        String file = Files.writeString(temp.resolve("plan.json"), EXAMPLE).toString();
        assertEquals(2, command("run-agent", file, "1-1-1-1-1", "5000"));
        assertEquals(2, command("run-agent", file, id, "65536"));
        assertEquals(2, command("run-agent", file, id, "1234", "unwanted"));
        var out = new PrintStream(log);
        assertEquals(2, LocalFlowCommand.run(new String[]{"run-agent", file, id, "1234"},
                temp.resolve("schedules"), Clock.systemUTC(), null, out, out));
        assertTrue(log.toString().contains("interactive terminal"));
    }
}
