import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.*;
import java.util.regex.Pattern;

public class AgentIntegration {
    public static void main(String[] args) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("agent jar required");
        var received = new CompletableFuture<String>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/metrics", x -> {
            try {
                if (!"POST".equals(x.getRequestMethod()) ||
                    !"Bearer synthetic-test-token".equals(x.getRequestHeaders().getFirst("Authorization")) ||
                    !"application/json".equals(x.getRequestHeaders().getFirst("Content-Type"))) {
                    x.sendResponseHeaders(401, -1);
                    received.completeExceptionally(new AssertionError("invalid request"));
                    return;
                }
                received.complete(new String(x.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                x.sendResponseHeaders(204, -1);
            } finally { x.close(); }
        });
        server.start();
        Process child = null;
        try {
            String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
            ProcessBuilder builder = new ProcessBuilder(java, "-javaagent:" + args[0],
                "-cp", System.getProperty("java.class.path"), "AgentIntegration$Workload");
            builder.environment().put("OPENVEYRA_ENDPOINT", "http://127.0.0.1:" + server.getAddress().getPort() + "/metrics");
            builder.environment().put("OPENVEYRA_TOKEN", "synthetic-test-token");
            builder.environment().put("OPENVEYRA_INTERVAL_SECONDS", "1");
            child = builder.inheritIO().start();
            String metric = received.get(10, TimeUnit.SECONDS);
            for (String k : new String[]{"schemaVersion", "timestampEpochMs", "uptimeMs", "heapUsedBytes",
                    "heapCommittedBytes", "heapMaxBytes", "liveThreads", "gcCollections", "gcCollectionTimeMs", "processCpuTimeNs"}) {
                if (!Pattern.compile("\"" + k + "\":-?\\d+").matcher(metric).find())
                    throw new AssertionError("missing numeric metric " + k);
            }
            if (!Pattern.compile("\"instanceId\":\"[0-9a-f-]{36}\"").matcher(metric).find())
                throw new AssertionError("invalid instance id");
            if (metric.contains("synthetic-test-token")) throw new AssertionError("token in payload");
            System.out.println("PASS: real JVM metrics sent via authenticated HTTP: " + metric);
            if (!child.waitFor(10, TimeUnit.SECONDS) || child.exitValue() != 0)
                throw new AssertionError("workload did not exit normally");
        } finally {
            if (child != null && child.isAlive()) child.destroyForcibly().waitFor();
            server.stop(0);
        }
    }

    public static final class Workload {
        public static void main(String[] args) throws Exception {
            Thread.sleep(4000);
        }
    }
}
