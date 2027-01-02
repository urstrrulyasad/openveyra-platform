package org.openveyra.cli;

import com.sun.net.httpserver.HttpServer;
import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class SelectedHeapTest {
    private static final String TOKEN = "synthetic-read-only-token";
    private static final String ID = UUID.randomUUID().toString();

    private String entry(String id, long received, int maximum) {
        return "{\"latest\":{\"instanceId\":\"" + id + "\",\"receivedAtEpochMs\":" + received
                + ",\"schemaVersion\":1,\"heapUsedBytes\":80,\"heapCommittedBytes\":90,\"heapMaxBytes\":"
                + maximum + ",\"uptimeMs\":7000,\"gcCollectionTimeMs\":123,\"liveThreads\":7}}";
    }

    @Test void refuseInvalidOptionsBeforeRequestingCredentials() {
        for (String options : List.of("--instance invalid --port 8080","--instance " + ID + " --port 65536",
                "--instance " + ID + " --port 0", "--instance " + ID + " --port 8080 --pid 1",
                "--instance " + ID + " --port 8080 --json --json","--instance " + ID,
                "--port 8080 --instance " + ID, "--instance " + ID + " --port http://localhost",
                "--instance " + ID + " --port 8080 --token synthetic-value")) {
            var log = new ByteArrayOutputStream();
            var output = new PrintStream(log);
            assertEquals(2,HeapDiagnosticCommand.run(("diagnose --isolated-heap " + options).split(" "),
                    output,output,()->fail("Unexpected prompt")));
            assertFalse(log.toString().contains("synthetic-value"));
        }
    }

    @Test void selectOneAuthenticatedSampleWithoutFallbackOrWorkerCredentials() throws Exception {
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
        var body = new AtomicReference<>("");
        var calls = new AtomicInteger();
        server.createContext("/api/v1/instances", exchange -> {
            try (exchange) {
                calls.incrementAndGet();
                if (!"GET".equals(exchange.getRequestMethod())
                        || !("Bearer "+TOKEN).equals(exchange.getRequestHeaders().getFirst("Authorization"))) {
                    exchange.sendResponseHeaders(401,-1); return;
                }
                byte[] response = body.get().getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200,response.length);
                exchange.getResponseBody().write(response);
            }
        });
        server.start();
        String previous = System.getProperty("openveyra.home");
        try {
            System.clearProperty("openveyra.home");
            String[] args = {"diagnose","--isolated-heap","--instance",ID,"--port",
                    String.valueOf(server.getAddress().getPort()),"--json"};
            long now = System.currentTimeMillis();
            String target = entry(ID,now,100), other = entry(UUID.randomUUID().toString(),now,300);
            body.set("{\"instances\":[" + other + "," + target + "]}");
            char[] credential = TOKEN.toCharArray();
            var sample = HeapDiagnosticCommand.sample(args,()->credential);
            assertEquals(new HeapDiagnosticCommand.Sample(80,100,now), sample);
            assertArrayEquals(new char[credential.length],credential);
            assertEquals(1,calls.get());
            String extended = target.replace("\"schemaVersion\":1",
                    "\"schemaVersion\":5,\"hikariPools\":1,\"hikariActive\":1,\"hikariIdle\":0,\"hikariWaiting\":2");
            body.set("{\"instances\":[" + extended + "]}");
            assertEquals(sample,HeapDiagnosticCommand.sample(args,()->TOKEN.toCharArray()));
            for (String invalid : List.of(extended.replace("Pools\":1","Pools\":0"),
                    extended.replace("schemaVersion\":5","schemaVersion\":9"),
                    extended.replace("schemaVersion\":5","schemaVersion\":1"))) {
                body.set("{\"instances\":[" + invalid + "]}");
                assertThrows(IOException.class,()->HeapDiagnosticCommand.sample(args,()->TOKEN.toCharArray()));
            }
            body.set("{\"instances\":[" + target + "]}");
            // This development checkout has no installed boundary. A valid
            // collector response must not produce an unconfined result.
            var output = new ByteArrayOutputStream();
            var logs = new ByteArrayOutputStream();
            assertEquals(2, HeapDiagnosticCommand.run(args,new PrintStream(output),
                    new PrintStream(logs),()->TOKEN.toCharArray()));
            assertEquals(0,output.size());
            assertFalse(logs.toString().contains(TOKEN));
            assertFalse(logs.toString().contains(ID));
            for (String entries : List.of(target+","+target,other,entry(ID,now,-1),
                    entry(ID,now-960000,100),entry(ID,now+120000,100),entry(ID,now,79))) {
                body.set("{\"instances\":[" + entries + "]}");
                char[] secret = TOKEN.toCharArray();
                assertThrows(IOException.class,()->HeapDiagnosticCommand.sample(args,()->secret));
                assertArrayEquals(new char[secret.length],secret);
            }
            assertThrows(IOException.class,()->HeapDiagnosticCommand.sample(args,null));
            assertThrows(IOException.class,()->HeapDiagnosticCommand.sample(args,()->"invalid-synthetic-value".toCharArray()));
        } finally {
            if (previous != null) System.setProperty("openveyra.home",previous);
            server.stop(0);
        }
    }
}
