package org.openveyra.collector;

import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.flow.DiagnosticSchedule;
import static org.junit.jupiter.api.Assertions.*;

class ScheduleRoundTripTest {
    @TempDir Path dir;
    private final String id = UUID.randomUUID().toString();
    private final Clock clock = Clock.systemUTC();
    private int command(String... args) {
        var sink = new PrintStream(OutputStream.nullOutputStream());
        return LocalFlowCommand.run(args, dir.resolve("plans"), clock, null, sink, sink);
    }

    @Test void portableTemplateCannotActivateOrRetargetPlans() throws Exception {
        Path file = dir.resolve("plan.json");
        assertEquals(0, command("create","private-name",id,"7","parallel","gc-analysis,thread-analysis",
                "ATTENTION","memory-analysis"));
        assertEquals(0, command("export","private-name",file.toString()));
        String json = Files.readString(file);
        assertFalse(json.contains(id));
        assertFalse(json.contains("private-name"));
        assertFalse(json.contains("ACTIVE"));
        assertEquals(2, command("export","private-name",file.toString()));
        assertEquals(json, Files.readString(file));
        assertEquals(0, command("import","copy",id,file.toString()));
        var scheduler = new DiagnosticSchedule(dir.resolve("plans"), clock);
        var copy = scheduler.list().get(0);
        assertTrue(copy.paused());
        assertEquals(List.of("gc-analysis","thread-analysis"), copy.primary());
        assertEquals(List.of("memory-analysis"), copy.followUp());
        assertEquals(DiagnosticSchedule.Trigger.ATTENTION, copy.trigger());
        assertEquals(2, command("replace","private-name",id,file.toString()));
        assertEquals(0, command("pause","private-name"));
        var before = scheduler.list();
        assertEquals(2, command("replace","copy",UUID.randomUUID().toString(),file.toString()));
        Files.writeString(file, json.replace(":7,", ":0,"));
        assertEquals(2, command("replace","copy",id,file.toString()));
        assertEquals(before,scheduler.list());
        Files.writeString(file, json.replace(":7,", ":30,").replace("parallel","sequential"));
        assertEquals(0, command("replace","copy",id,file.toString()));
        var changed = scheduler.list().get(0);
        assertEquals(30,changed.intervalMinutes());
        assertEquals("SEQUENTIAL",changed.mode().name());
        assertEquals(copy.instanceId(),changed.instanceId());
        assertEquals(DiagnosticSchedule.Outcome.NEVER_RUN,changed.outcome());
        assertEquals(before.get(1),scheduler.list().get(1));
        assertTrue(changed.paused());
        assertTrue(scheduler.tick((x,y,z) -> fail("paused plans must not run")).isEmpty());
    }
}
