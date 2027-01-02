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

    @Test void rebindRequiresPausedMatchingTargetAndSeparateResume() throws Exception {
        String next = "05bebb74-aac2-4832-b1d1-1040d3ab24dc";
        String other = UUID.randomUUID().toString();
        Path state = dir.resolve("plans");
        assertEquals(0, command("create","monitor",id,"9","parallel","gc-analysis,thread-analysis",
                "ALWAYS","memory-analysis"));
        assertEquals(0, command("create","second",other,"5","sequential","gc-analysis"));
        assertEquals(0, command("pause","second"));
        var scheduler = new DiagnosticSchedule(state,clock);
        var failed = scheduler.tick((instance, agents, mode) -> { throw new java.io.IOException(); }).orElseThrow();
        assertEquals(DiagnosticSchedule.Outcome.FAILED, failed.outcome());
        byte[] active = Files.readAllBytes(state);
        assertEquals(2, command("rebind","monitor",id,next));
        assertArrayEquals(active,Files.readAllBytes(state));
        assertEquals(0, command("pause","monitor"));
        byte[] paused = Files.readAllBytes(state);
        var untouched = scheduler.list().get(1);
        for (String invalid : List.of(id,"0-0-0-0-0",next.toUpperCase(java.util.Locale.ROOT),"bad-id"))
            assertEquals(2, command("rebind","monitor",id,invalid));
        assertEquals(2, command("rebind","missing",id,next));
        assertEquals(2, command("rebind","monitor",other,next));
        assertEquals(2, command("rebind","monitor",id));
        assertEquals(2, command("rebind","monitor",id,next,"resume"));
        assertArrayEquals(paused,Files.readAllBytes(state));

        assertEquals(0, command("rebind","monitor",id,next));
        var fresh = new DiagnosticSchedule(state,clock);
        var plan = fresh.list().get(0);
        assertEquals(UUID.fromString(next),plan.instanceId());
        assertEquals(failed.primary(),plan.primary());
        assertEquals(failed.mode(),plan.mode());
        assertEquals(failed.trigger(),plan.trigger());
        assertEquals(failed.followUp(),plan.followUp());
        assertEquals(failed.intervalMinutes(),plan.intervalMinutes());
        assertTrue(plan.paused());
        assertEquals(0,plan.lastRunMs());
        assertEquals(DiagnosticSchedule.Outcome.NEVER_RUN,plan.outcome());
        assertEquals(2, command("rebind","monitor",id,other), "stale operator");
        assertEquals(plan,fresh.list().get(0));
        assertTrue(fresh.tick((x,y,z) -> fail("rebinding may not start the watcher")).isEmpty());
        assertEquals(0,command("resume","monitor"));
        var ran = fresh.tick((instance,agents,mode) -> {
            assertEquals(plan.instanceId(),instance);
            return new DiagnosticSchedule.Batch(java.util.Collections.nCopies(agents.size(),
                    org.openveyra.agents.CommunityDiagnostics.Status.ATTENTION));
        }).orElseThrow();
        assertEquals(DiagnosticSchedule.Outcome.BRANCH_COMPLETE,ran.outcome());
        assertEquals(untouched,fresh.list().get(1));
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
