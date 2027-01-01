package org.openveyra.collector;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.flow.DiagnosticSchedule;

import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;

class ScheduleTemplateTest {
    @TempDir Path temp;
    @Test void importIsPausedAndUntrustedDataCannotSupplyExecutionAuthority() throws Exception {
        String valid = """
            {"format":"openveyra.schedule.v1","intervalMinutes":15,"mode":"parallel",
             "steps":["memory-analysis"],"condition":"ATTENTION","followUp":["gc-analysis"]}
            """.trim();
        var file = temp.resolve("schedule.json");
        var state = temp.resolve("data").resolve("plans");
        var out = new PrintStream(OutputStream.nullOutputStream());
        var id = UUID.randomUUID();
        var args = new String[]{"import", "demo", id.toString(), file.toString()};
        var clock = Clock.systemUTC();
        var scheduler = new DiagnosticSchedule(state, clock);
        for (String invalid : List.of(valid + "{}", valid.replace("15", "1.5"), valid.replace("15", "1441"),
                valid.replace("ATTENTION", "NEVER"), valid.replace("memory-analysis", "all"),
                valid.replace("gc-analysis", "exec"), valid.replace("15", "15,\"intervalMinutes\":1"),
                valid.replace("15", "15,\"token\":\"fake\""), valid.replace("15", "15,\"enabled\":true"),
                valid.replace("memory-analysis", "memory-analysis\",\"memory-analysis"), " ".repeat(4097))) {
            Files.writeString(file, invalid);
            assertEquals(2, LocalFlowCommand.run(args, state, clock, null, out, out));
            assertTrue(scheduler.list().isEmpty());
        }
        Files.writeString(file, valid);
        assertEquals(0, LocalFlowCommand.run(args, state, clock, null, out, out));
        assertEquals(2, LocalFlowCommand.run(args, state, clock, null, out, out));
        var plan = scheduler.list().get(0);
        assertEquals(id, plan.instanceId());
        assertTrue(plan.paused());
        assertEquals(15, plan.intervalMinutes());
        assertEquals(List.of("gc-analysis"), plan.followUp());
        assertTrue(scheduler.tick((x,y,z) -> { throw new AssertionError("ran an imported plan"); }).isEmpty());
    }
}
