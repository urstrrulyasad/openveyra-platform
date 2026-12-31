import java.net.URI;
import java.net.http.*;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.*;
import org.openveyra.collector.Collector;
import org.openveyra.shield.RuntimeObservation;
import org.openveyra.shield.RuntimeObservation.Kind;
import org.openveyra.shield.ShieldEngine;
import org.openveyra.shield.ShieldJdbcDriver;
import org.openveyra.shield.ShieldRuntimeGuards;
import java.nio.file.Path;
import java.sql.*;

public class ObserveIntegration {
    private static final String INGEST = "observe-ingest-test-token";
    private static final String READ = "observe-read-test-token";
    private static void check(boolean ok, String reason) {
        if (!ok) throw new AssertionError(reason);
    }
    public static void main(String[] args) throws Exception {
        var method = Class.forName("org.openveyra.agent.TelemetryAgent")
            .getDeclaredMethod("sample", String.class);
        method.setAccessible(true);
        String id = UUID.randomUUID().toString();
        String v1 = (String) method.invoke(null, id);
        check(v1.contains("\"schemaVersion\":1"), "no MBean must retain v1");
        try (Collector c = new Collector(0, INGEST, READ)) {
            c.start();
            var client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
            String base = "http://127.0.0.1:" + c.port();
            check(post(client, base, v1) == 204, "legacy sample rejected");
            var pool = Executors.newFixedThreadPool(4);
            try {
                for (int i = 0; i < 100; i++) pool.submit(() -> {
                    RuntimeObservation.record(Kind.JDBC, 5_000_000L, false);
                    RuntimeObservation.record(Kind.KAFKA_PUBLISH, 200_000_000L, true);
                });
            } finally {
                pool.shutdown();
                check(pool.awaitTermination(5, TimeUnit.SECONDS), "operations timed out");
            }
            RuntimeObservation.record(Kind.HTTP, 2_000_000L, false);
            RuntimeObservation.record(Kind.POOL, 1_000_000L, false);
            RuntimeObservation.record(Kind.KAFKA_CONSUME, 1_500_000_000L, false);
            String v2 = (String) method.invoke(null, id);
            for (String expected : new String[]{"\"schemaVersion\":2", "\"jdbcCount\":100",
                "\"jdbcTotalMicros\":500000", "\"jdbcLe10ms\":100", "\"kafkaPublishErrors\":100",
                "\"kafkaConsumeOver1000ms\":1", "\"httpCount\":1", "\"poolCount\":1"})
                check(v2.contains(expected), "missing aggregate " + expected);
            check(post(client, base, v2) == 204, "v2 rejected");
            check(post(client, base, v2.replace("\"jdbcCount\":100", "\"jdbcCount\":99")) == 400,
                "inconsistent histogram accepted");
            check(post(client, base, v2.substring(0, v2.length()-1)+",\"sqlText\":1}") == 400,
                "unexpected payload field accepted");
            if (args.length == 1 && args[0].equals("--jdbc")) {
                var engine = new ShieldEngine(ShieldEngine.ShieldPolicy.bankingDefault(Path.of(".")));
                try (Connection raw = DriverManager.getConnection("jdbc:h2:mem:observe_live");
                     Connection connection = ShieldJdbcDriver.wrap(raw, new ShieldRuntimeGuards(engine));
                     Statement statement = connection.createStatement()) {
                    statement.execute("CREATE TABLE sample(id INT PRIMARY KEY, note VARCHAR(64))");
                    try (PreparedStatement insert = connection.prepareStatement("INSERT INTO sample VALUES (?, ?)")) {
                        insert.setInt(1, 1);
                        insert.setString(2, "private-customer-note");
                        check(insert.executeUpdate() == 1, "database insert");
                        insert.setInt(1, 2);
                        insert.addBatch();
                        check(insert.executeBatch().length == 1, "database batch");
                    }
                    try (ResultSet rs = statement.executeQuery("SELECT note FROM sample")) {
                        check(rs.next() && rs.getString(1).equals("private-customer-note"), "database read");
                    }
                    try {
                        statement.executeQuery("SELECT * FROM absent_table");
                        throw new AssertionError("missing table did not fail");
                    } catch (SQLException expected) { }
                }
                String jdbcSample = (String) method.invoke(null, id);
                check(jdbcSample.contains("\"jdbcCount\":105") && jdbcSample.contains("\"jdbcErrors\":1"),
                    "real JDBC operation counts");
                check(!jdbcSample.contains("private-customer-note") && !jdbcSample.contains("SELECT"),
                    "database content leaked");
                check(post(client, base, jdbcSample) == 204, "real JDBC sample rejected");
            }
            String expectedCount = args.length == 1 && args[0].equals("--jdbc") ? "105" : "100";
            var response = client.send(HttpRequest.newBuilder(URI.create(base+"/api/v1/instances"))
                .timeout(Duration.ofSeconds(3)).header("Authorization", "Bearer "+READ).GET().build(),
                HttpResponse.BodyHandlers.ofString());
            check(response.statusCode()==200 && response.body().contains("\"jdbcCount\":" + expectedCount)
                && !response.body().contains("sqlText") && !response.body().contains("private-customer-note"), "collector output mismatch");
        }
        System.out.println("Observe v1/v2 authenticated HTTP, operation aggregates, concurrency and rejection passed");
    }
    private static int post(HttpClient c, String base, String body) throws Exception {
        return c.send(HttpRequest.newBuilder(URI.create(base+"/api/v1/metrics"))
            .timeout(Duration.ofSeconds(3)).header("Authorization", "Bearer "+INGEST)
            .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(body)).build(),
            HttpResponse.BodyHandlers.discarding()).statusCode();
    }
}
