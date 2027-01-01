package org.openveyra.cli;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import static org.junit.jupiter.api.Assertions.*;

class OptimizeCommandTest {
    private static final String TOKEN = "synthetic-optimizer-reader";
    @Test void selectedTargetOnlyAndFailClosed() throws Exception {
        String first = UUID.randomUUID().toString(), second = UUID.randomUUID().toString();
        var body = new AtomicReference<>("");
        var response = new AtomicInteger(200);
        var requests = new AtomicInteger();
        var redirected = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
        server.createContext("/api/v1/instances", ex -> {
            try (ex) {
                requests.incrementAndGet();
                if (!("Bearer "+ TOKEN).equals(ex.getRequestHeaders().getFirst("Authorization"))
                        || !"GET".equals(ex.getRequestMethod())) {
                    ex.sendResponseHeaders(401,-1); return;
                }
                if (response.get() == 302) ex.getResponseHeaders().set("Location","/redirect");
                if (response.get() != 200) {ex.sendResponseHeaders(response.get(),-1); return;}
                byte[] bytes = body.get().getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(200,bytes.length); ex.getResponseBody().write(bytes);
            }
        });
        server.createContext("/redirect", ex -> {redirected.incrementAndGet();ex.sendResponseHeaders(204,-1);ex.close();});
        server.start();
        try {
            var output = new ByteArrayOutputStream();
            var out = new PrintStream(output);
            int port = server.getAddress().getPort();
            String[] args = {"optimize","--instance",second,"--port",Integer.toString(port),"--json"};
            long now = System.currentTimeMillis();
            String low = sample(first,now,10,100,1), high = sample(second,now,90,100,100);
            body.set("{\"instances\":["+low+","+high+"]}");
            char[] secret = TOKEN.toCharArray();
            assertEquals(0,OptimizeCommand.run(args,out,out,()->secret));
            String report = output.toString(StandardCharsets.UTF_8);
            assertTrue(report.contains("\"target\":\""+second+"\""));
            assertTrue(report.contains("\"heapUsedPct\":90.0"));
            assertTrue(report.contains("\"gcTimePct\":10.0"));
            assertTrue(report.contains("\"processors\":null"));
            assertFalse(report.contains(first));
            assertFalse(report.contains(TOKEN));
            for(char ch : secret) assertEquals('\0',ch);
            int count = requests.get();
            for (String[] invalid : new String[][]{
                    {"optimize","--instance",second}, {"optimize","--port",Integer.toString(port)},
                    {"optimize","--instance","invalid","--port","12"}, {"optimize","--self","--instance",second,"--port","12"},
                    {"optimize","--json","--json"}, {"optimize","--unknown"}}) {
                assertEquals(2,OptimizeCommand.run(invalid,out,out,()->fail("invalid args prompted")));
            }
            assertEquals(count,requests.get());
            for (String rejected : new String[]{"{\"instances\":["+low+"]}",
                    "{\"instances\":["+high+","+high+"]}",
                    "{\"instances\":["+sample(second,now-16*60_000,90,100,0)+"]}",
                    "{\"instances\":["+sample(second,now,101,100,0)+"]}",
                    "{}", "{\"instances\":[],\"instances\":[]}"}) {
                body.set(rejected);output.reset();
                assertEquals(2,OptimizeCommand.run(args,out,out,()->TOKEN.toCharArray()));
                assertFalse(output.toString().contains("mxbean-live"));
            }
            body.set("{\"instances\":["+sample(second,now,10,-1,0)+"]}");
            output.reset();
            assertEquals(0,OptimizeCommand.run(args,out,out,()->TOKEN.toCharArray()));
            assertTrue(output.toString().contains("\"heapUsedPct\":null"));
            response.set(302);
            assertEquals(2,OptimizeCommand.run(args,out,out,()->TOKEN.toCharArray()));
            assertEquals(0,redirected.get());
            response.set(401);
            assertEquals(2,OptimizeCommand.run(args,out,out,()->TOKEN.toCharArray()));
        } finally {server.stop(0);}
    }
    private static String sample(String id,long now,long used,long max,long gc) {
        return "{\"latest\":{\"instanceId\":\""+id+"\",\"schemaVersion\":1,\"receivedAtEpochMs\":"+now
                +",\"heapUsedBytes\":"+used+",\"heapCommittedBytes\":100,\"heapMaxBytes\":"+max
                +",\"gcCollectionTimeMs\":"+gc+",\"uptimeMs\":1000,\"liveThreads\":12},\"history\":[]}";
    }
}
