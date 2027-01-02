package org.openveyra.collector;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.flow.DiagnosticSchedule;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.web.servlet.context.ServletWebServerApplicationContext;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;

class LocalFlowLiveH2Test {
    @TempDir Path temp;
    @Test void scheduledBranchUsesRealSpringCollectorAndEmbeddedDatabase() throws Exception {
        exercise(false);
    }
    @Test void customAgentUsesAuthenticatedReadAndNoSchedule() throws Exception {
        exercise(true);
    }
    // Isolate operations: a branched tick already consumes the per-tenant burst.
    private void exercise(boolean custom) throws Exception {
        final String read = "synthetic-local-read-long-token", ingest = "synthetic-local-ingest-long-token";
        try (var app = new SpringApplicationBuilder(EnterpriseApplication.class).run(
                "--server.address=127.0.0.1", "--server.port=0",
                "--OPENVEYRA_INGEST_TOKEN=" + ingest, "--OPENVEYRA_READ_TOKEN=" + read,
                "--OPENVEYRA_BANKING_MODE=true", "--spring.datasource.url=jdbc:h2:mem:flow_" + UUID.randomUUID().toString().replace("-", ""),
                "--spring.datasource.username=sa", "--spring.datasource.password=", "--spring.flyway.target=latest")) {
            int port = ((ServletWebServerApplicationContext) app).getWebServer().getPort();
            UUID id = UUID.randomUUID();
            String sample = "{\"schemaVersion\":1,\"instanceId\":\"" + id + "\",\"timestampEpochMs\":" + System.currentTimeMillis()
                    + ",\"uptimeMs\":10000,\"heapUsedBytes\":900,\"heapCommittedBytes\":1000,\"heapMaxBytes\":1000,"
                    + "\"liveThreads\":5,\"gcCollections\":2,\"gcCollectionTimeMs\":4,\"processCpuTimeNs\":10000}";
            HttpURLConnection post = (HttpURLConnection) URI.create("http://127.0.0.1:" + port + "/api/v1/metrics")
                    .toURL().openConnection(Proxy.NO_PROXY);
            try {
                post.setRequestMethod("POST"); post.setDoOutput(true); post.setConnectTimeout(2000); post.setReadTimeout(3000);
                post.setRequestProperty("Authorization", "Bearer " + ingest);
                post.setRequestProperty("Content-Type", "application/json");
                try (var body = post.getOutputStream()) { body.write(sample.getBytes(StandardCharsets.UTF_8)); }
                assertEquals(204, post.getResponseCode());
            } finally { post.disconnect(); }
            var bytes = new ByteArrayOutputStream();
            var out = new PrintStream(bytes);
            Path state = temp.resolve("state");
            Clock clock = Clock.systemUTC();
            if (custom) {
                String file = java.nio.file.Files.writeString(temp.resolve("agent.json"), CustomAgentPlanTest.EXAMPLE).toString();
                char[] secret = read.toCharArray();
                assertEquals(0, LocalFlowCommand.run(new String[]{"run-agent",file,id.toString(),Integer.toString(port)},
                        state, clock, label -> secret, out, out));
                assertArrayEquals(new char[secret.length], secret);
                assertTrue(bytes.toString().contains("jvm-diagnostic: ATTENTION"));
                assertTrue(bytes.toString().contains("memory-analysis:"));
                assertFalse(bytes.toString().contains(read));
                assertFalse(java.nio.file.Files.exists(state));
                return;
            }
            // Only the replacement instance has retained samples. Both stages must use its binding.
            String previous = UUID.randomUUID().toString();
            assertEquals(0, LocalFlowCommand.run(new String[]{"create","real-h2",previous,"5","sequential","jvm-diagnostic",
                    "ATTENTION","memory-analysis"}, state, clock, null, out, out));
            assertEquals(0, LocalFlowCommand.run(new String[]{"pause","real-h2"}, state, clock, null, out, out));
            assertEquals(0, LocalFlowCommand.run(new String[]{"rebind","real-h2",previous,id.toString()},
                    state, clock, null, out, out));
            assertEquals(0, LocalFlowCommand.run(new String[]{"resume","real-h2"}, state, clock, null, out, out));
            assertEquals(0, LocalFlowCommand.run(new String[]{"tick", Integer.toString(port)}, state, clock,
                    label -> read.toCharArray(), out, out));
            assertEquals(DiagnosticSchedule.Outcome.BRANCH_COMPLETE, new DiagnosticSchedule(state, clock).list().get(0).outcome());
        }
    }
}
