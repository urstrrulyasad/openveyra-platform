package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.security.AuditLedger;
import org.openveyra.security.SentinelEngine;
import org.openveyra.security.SentinelEngine.Capability;
import org.openveyra.security.SentinelEngine.ScopedToken;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class TuningComparisonTest {
    @TempDir Path dir;
    private static final String BEFORE = row(1000, 4000, 10, 512);
    private static final String WIN = row(1050, 4000, 10, 512);
    private static final String VALID = experiment(WIN, BEFORE, WIN);

    private static String row(int throughput, int latency, int errors, int memory) {
        return "{\"throughput\":" + throughput + ",\"p99Micros\":" + latency
                + ",\"errorPpm\":" + errors + ",\"rssMiB\":" + memory + "}";
    }

    private static String experiment(String... candidates) {
        return "{\"format\":\"openveyra.tuning.v1\",\"workload\":\"sensitive-label\",\"jdk\":21,"
                + "\"change\":\"HEAP_LIMIT\",\"memoryBudgetMiB\":2048,\"maxP99Micros\":5000,\"maxErrorPpm\":100,"
                + "\"baseline\":[" + String.join(",", Collections.nCopies(candidates.length, BEFORE))
                + "],\"candidate\":[" + String.join(",", candidates) + "]}";
    }

    private String run(String input, int code) throws Exception {
        Path file = Files.writeString(dir.resolve("experiment.json"), input);
        var output = new ByteArrayOutputStream();
        var out = new PrintStream(output);
        assertEquals(code, OpenVeyraCli.run(new String[]{"optimize","--compare",file.toString(),"--json"}, out, out),
                output.toString());
        assertEquals(input, Files.readString(file));
        assertFalse(output.toString().contains("sensitive-label"));
        assertFalse(output.toString().contains(file.toString()));
        if (code != 2) {
            var result = (Map<?,?>)BoundedJson.readCollectorSnapshot(output.toByteArray());
            assertEquals(false,result.get("approved"));
            assertEquals(false,result.get("autoMutation"));
        }
        return output.toString();
    }

    @Test void repeatedGainIsNeverPermissionToApply() throws Exception {
        assertTrue(run(VALID,0).contains("REVIEW_REQUIRED"));
        assertTrue(run(VALID.replace("HEAP_LIMIT","COLLECTOR"),0).contains("RESTART_REQUIRED"));
        assertTrue(run(VALID.replace("HEAP_LIMIT","UNIFIED_LOGGING"),0).contains("DYNAMIC_IF_SUPPORTED"));
        var latencyWin = row(1000,3800,10,512);
        assertTrue(run(experiment(latencyWin, BEFORE, latencyWin),0).contains("\"latencyWins\":2"));
        assertTrue(run(experiment(WIN, BEFORE, latencyWin),3).contains("NO_CLEAR_GAIN"));
        assertTrue(run(experiment(WIN, WIN, BEFORE, BEFORE),3).contains("NO_CLEAR_GAIN"));
        assertTrue(run(experiment(WIN, WIN, WIN, BEFORE),0).contains("REVIEW_REQUIRED"));
    }

    @Test void singleRegressionOrBudgetBreachOutweighsGains() throws Exception {
        for (var entry : Map.of("P99_REGRESSION",row(1000,4200,10,512),
                "THROUGHPUT_REGRESSION",row(950,4000,10,512),
                "ERROR_INCREASE",row(1000,4000,11,512), "MEMORY_BUDGET",row(1000,4000,10,2049),
                "P99_BUDGET",row(1000,5001,10,512),"ERROR_BUDGET",row(1000,4000,101,512)).entrySet()) {
            var result = run(experiment(WIN, WIN, entry.getValue()),3);
            assertTrue(result.contains(entry.getKey()));
            assertTrue(result.contains("ROLLBACK_RECOMMENDED"));
        }
        String improved = row(1100,3000,0,400);
        assertTrue(run(experiment(improved,improved,improved).replace("2048","450"),3)
                .contains("INCONCLUSIVE_BASELINE"));
    }

    @Test void rejectsAmbiguousExperimentsBeforeProducingAdvice() throws Exception {
        for (String invalid : List.of(experiment(WIN,WIN),experiment(Collections.nCopies(21,WIN).toArray(String[]::new)),
                VALID.replace("HEAP_LIMIT","CUSTOM"),VALID.replace("HEAP_LIMIT","UNIFIED_LOGGING").replace(":21,",":8,"),
                VALID.replace(":21,",":22,"),VALID.replace("1050","1050.0"),VALID.replace("1050","1e3"),
                VALID.replace("1050","1000000001"), VALID.replace("1050","-1"), VALID.replace("512","0"),
                VALID.replace("\"candidate\":[","\"candidate\":["+WIN+","),
                VALID.replace("\"jdk\":21","\"jdk\":21,\"jdk\":21"),
                VALID.replace("\"jdk\":21","\"jdk\":21,\"command\":\"not-supported\""),
                VALID.replace("sensitive-label","not valid")," ".repeat(65537),VALID+"{}"))
            run(invalid,2);
        var out = new PrintStream(new ByteArrayOutputStream());
        for (String[] args : List.of(new String[]{"optimize","--compare"},
                new String[]{"optimize","--compare","file","--self"},
                new String[]{"optimize","--compare","file","--apply"},
                new String[]{"optimize","--instance",UUID.randomUUID().toString(),"--compare","file"}))
            assertEquals(2, OptimizeCommand.run(args,out,out,()->fail("must not prompt")));
    }

    @Test void proposalPermissionIsScopedRevocableAndSingleUse() throws Exception {
        var data = BoundedJson.readCollectorSnapshot(VALID.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        var gate = new SentinelEngine(new AuditLedger(), true);
        var now = Instant.now();
        var denied = new ScopedToken("id","agent",Set.of(Capability.READ_TELEMETRY),now.plusSeconds(30),"once",1);
        assertThrows(SecurityException.class,()->TuningComparison.compare(data,gate,denied,now));
        var proposal = new ScopedToken("id2","agent",Set.of(Capability.PROPOSE_TUNING),now.plusSeconds(30),"one",1);
        assertNotNull(TuningComparison.compare(data,gate,proposal,now));
        assertThrows(SecurityException.class,()->TuningComparison.compare(data,gate,proposal,now));
        gate.activateKillSwitch("operator","pause");
        var unused = new ScopedToken("id3","agent",Set.of(Capability.PROPOSE_TUNING),now.plusSeconds(30),"two",1);
        assertThrows(SecurityException.class,()->TuningComparison.compare(data,gate,unused,now));
    }
}
