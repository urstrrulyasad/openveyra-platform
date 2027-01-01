import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import java.lang.management.ManagementFactory;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.*;
import java.sql.SQLException;
import java.util.concurrent.CompletableFuture;
import java.util.function.Consumer;
import javax.management.ObjectName;
import javax.management.openmbean.CompositeData;
import org.h2.jdbcx.JdbcDataSource;
import org.openveyra.shield.*;

public class ObserveAdapters {
    private static final String PRIVATE = "synthetic-payload";
    private static void check(boolean ok) { if (!ok) throw new AssertionError(); }
    private static void counts(String key, long count, long errors) throws Exception {
        var data = (CompositeData) ManagementFactory.getPlatformMBeanServer().getAttribute(
                new ObjectName("org.openveyra.observe:type=Runtime"), "Snapshot");
        check(data.get(key+"Count").equals(count));
        check(data.get(key+"Errors").equals(errors));
        check(!data.toString().contains(PRIVATE));
    }
    public static void main(String[] args) throws Exception {
        JdbcDataSource pool = new JdbcDataSource();
        pool.setURL("jdbc:h2:mem:adapter");
        pool.setUser("sa");
        pool.setPassword("");
        HttpHandler handler = exchange -> {
            try (exchange) {
                exchange.sendResponseHeaders(exchange.getRequestURI().getPath().equals("/ok") ? 204 : 503, -1);
            }
        };
        var failure = new IllegalStateException(PRIVATE);
        Consumer<String> listener = record -> { if (record.equals(PRIVATE)) throw failure; };
        if (!Boolean.getBoolean("openveyra.observe.enabled")) {
            check(ObservedDataSource.wrap(pool) == pool);
            check(ObservedHttpHandler.wrap(handler) == handler);
            check(ObservedMessaging.listener(listener) == listener);
            var ack = new CompletableFuture<String>();
            check(ObservedMessaging.publish(() -> ack) == ack && ack.getNumberOfDependents() == 0);
            System.out.println("Observe adapters disabled by default");
            return;
        }
        var source = ObservedDataSource.wrap(pool);
        check(source != pool && ObservedDataSource.wrap(source) == source);
        check(source.unwrap(JdbcDataSource.class) == pool);
        try (var first = source.getConnection(); var second = source.getConnection("sa","")) {
            check(!first.isClosed() && !second.isClosed());
            try (var unexpected = source.getConnection("sa",PRIVATE)) {
                throw new AssertionError("expected pool failure");
            } catch (SQLException expected) { }
        }
        counts("pool",3,1);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
        server.createContext("/",ObservedHttpHandler.wrap(handler));
        server.start();
        try {
            var client = HttpClient.newHttpClient();
            for (String path : new String[]{"ok",PRIVATE}) {
                var req = HttpRequest.newBuilder(URI.create("http://127.0.0.1:"+server.getAddress().getPort()+"/"+path))
                        .timeout(java.time.Duration.ofSeconds(5)).build();
                check(client.send(req,HttpResponse.BodyHandlers.discarding()).statusCode()==(path.equals("ok")?204:503));
            }
        } finally { server.stop(0); }
        counts("http",2,1);
        var ack = new CompletableFuture<String>();
        check(ObservedMessaging.publish(() -> ack) == ack);
        counts("kafkaPublish",0,0);
        ack.complete(PRIVATE);
        ObservedMessaging.publish(() -> CompletableFuture.failedFuture(failure));
        ObservedMessaging.publish(CompletableFuture::new).cancel(false);
        try { ObservedMessaging.publish(() -> { throw failure; }); throw new AssertionError(); }
        catch (IllegalStateException e) { check(e == failure); }
        counts("kafkaPublish",4,3);
        var consumer = ObservedMessaging.listener(listener);
        consumer.accept("ok");
        try { consumer.accept(PRIVATE); throw new AssertionError(); }
        catch (IllegalStateException e) { check(e == failure); }
        counts("kafkaConsume",2,1);
        System.out.println("Observe H2 DataSource, loopback HTTP and async publish/listener adapters passed");
    }
}
