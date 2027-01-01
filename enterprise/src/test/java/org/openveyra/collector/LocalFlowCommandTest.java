package org.openveyra.collector;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.agents.CommunityDiagnostics;
import org.openveyra.flow.DiagnosticSchedule;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;

class LocalFlowCommandTest {
    @TempDir Path temp;
    private static final String TOKEN = "synthetic-local-read-token";
    @Test void commandPersistsPlanAndUsesOnlyAuthorizedReadOnlyLoopbackRequests() throws Exception {
        UUID id = UUID.randomUUID();
        Path state = temp.resolve("state");
        var log = new ByteArrayOutputStream();
        var out = new PrintStream(log);
        var clock = Clock.systemUTC();
        assertEquals(0, LocalFlowCommand.run(new String[]{"create", "daily", id.toString(), "5", "sequential",
                "jvm-diagnostic", "ATTENTION", "memory-analysis"}, state, clock, null, out, out));
        assertEquals(2, LocalFlowCommand.run(new String[]{"tick", "12345"}, state, clock, null, out, out));
        AtomicInteger first = new AtomicInteger(), second = new AtomicInteger(), forwarded = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/v1/platform/diagnostics/" + id + "/jvm-diagnostic/sequential", exchange -> {
            try {
                if (!("Bearer " + TOKEN).equals(exchange.getRequestHeaders().getFirst("Authorization"))
                        || !"GET".equals(exchange.getRequestMethod())) { exchange.sendResponseHeaders(401, -1); return; }
                first.incrementAndGet();
                byte[] body = response(id, "jvm-diagnostic", "ATTENTION").getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, body.length); exchange.getResponseBody().write(body);
            } finally { exchange.close(); }
        });
        server.createContext("/api/v1/platform/diagnostics/" + id + "/memory-analysis/sequential", exchange -> {
            try {
                if (!("Bearer " + TOKEN).equals(exchange.getRequestHeaders().getFirst("Authorization"))) {
                    exchange.sendResponseHeaders(401, -1); return;
                }
                second.incrementAndGet();
                byte[] body = response(id, "memory-analysis", "OBSERVED").getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, body.length); exchange.getResponseBody().write(body);
            } finally { exchange.close(); }
        });
        server.createContext("/api/v1/platform/diagnostics/" + id + "/gc-analysis/sequential", exchange -> {
            exchange.getResponseHeaders().set("Location", "/destination");
            exchange.sendResponseHeaders(307, -1); exchange.close();
        });
        server.createContext("/destination", exchange -> {
            forwarded.incrementAndGet(); exchange.sendResponseHeaders(204, -1); exchange.close();
        });
        server.start();
        try {
            char[] supplied = TOKEN.toCharArray();
            int port = server.getAddress().getPort();
            assertEquals(0, LocalFlowCommand.run(new String[]{"tick", Integer.toString(port)}, state, clock,
                    label -> supplied, out, out));
            assertEquals(1, first.get()); assertEquals(1, second.get());
            assertEquals(DiagnosticSchedule.Outcome.BRANCH_COMPLETE, new DiagnosticSchedule(state, clock).list().get(0).outcome());
            for (char c : supplied) assertEquals('\0', c);
            assertFalse(Files.readString(state).contains(TOKEN)); assertFalse(log.toString().contains(TOKEN));
            assertThrows(java.io.IOException.class, () -> LocalFlowCommand.diagnose(port, TOKEN.toCharArray(), id,
                    List.of("gc-analysis"), CommunityDiagnostics.Mode.SEQUENTIAL));
            assertEquals(0, forwarded.get());
            assertThrows(java.io.IOException.class, () -> LocalFlowCommand.diagnose(port, "wrong-synthetic-token".toCharArray(), id,
                    List.of("jvm-diagnostic"), CommunityDiagnostics.Mode.SEQUENTIAL));
            assertEquals(1, first.get());
        } finally { server.stop(0); }
    }
    private static String response(UUID id, String agent, String status) {
        return "{\"instanceId\":\"" + id + "\",\"source\":\"tenant-telemetry\",\"advisoryOnly\":true,"
                + "\"succeeded\":true,\"auditIntegrityOk\":true,\"mode\":\"sequential\",\"reports\":[{\"agentId\":\""
                + agent + "\",\"status\":\"" + status + "\"}]}";
    }
}
