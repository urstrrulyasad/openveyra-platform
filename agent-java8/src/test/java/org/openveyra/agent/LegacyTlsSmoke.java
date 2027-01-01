package org.openveyra.agent;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/** Self-contained HTTPS integration probe, run on actual Java 8 and 11 VMs. */
public final class LegacyTlsSmoke {
    private static final String TOKEN = "legacy-test-only-token";
    private static final String BODY = "{\"schemaVersion\":1}";

    private LegacyTlsSmoke() {}

    private static void check(boolean condition, String failure) {
        if (!condition) throw new AssertionError(failure);
    }

    private static URI endpoint(String host, int port, String path) {
        return URI.create("https://" + host + ":" + port + path);
    }

    private static HttpsServer server(final SSLContext context, final String protocol,
                                      final AtomicInteger requests,
                                      final AtomicReference<String> negotiated,
                                      final AtomicReference<String> auth,
                                      final AtomicReference<String> body,
                                      final int redirectPort) throws Exception {
        HttpsServer server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(context) {
            @Override public void configure(HttpsParameters parameters) {
                SSLParameters settings = context.getDefaultSSLParameters();
                settings.setProtocols(new String[]{protocol});
                parameters.setSSLParameters(settings);
            }
        });
        server.createContext("/metrics", exchange -> {
            try {
                requests.incrementAndGet();
                negotiated.set(((HttpsExchange) exchange).getSSLSession().getProtocol());
                auth.set(exchange.getRequestHeaders().getFirst("Authorization"));
                java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
                try (InputStream in = exchange.getRequestBody()) {
                    byte[] buffer = new byte[1024];
                    int count;
                    while ((count = in.read(buffer)) != -1) bytes.write(buffer, 0, count);
                }
                body.set(new String(bytes.toByteArray(), StandardCharsets.UTF_8));
                exchange.sendResponseHeaders(204, -1);
            } finally {
                exchange.close();
            }
        });
        server.createContext("/redirect", exchange -> {
            try {
                exchange.getResponseHeaders().set("Location",
                        "http://127.0.0.1:" + redirectPort + "/destination");
                exchange.sendResponseHeaders(307, -1);
            } finally {
                exchange.close();
            }
        });
        server.start();
        return server;
    }

    public static void main(String[] args) throws Exception {
        check(args.length == 2, "Expected server PKCS12 and trusted certificate store");
        final char[] password = "testonly".toCharArray();
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(Paths.get(args[0]))) { keys.load(in, password); }
        KeyManagerFactory managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        managers.init(keys, password);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(managers.getKeyManagers(), null, null);

        AtomicInteger requests = new AtomicInteger();
        AtomicInteger redirected = new AtomicInteger();
        AtomicReference<String> negotiated = new AtomicReference<String>();
        AtomicReference<String> auth = new AtomicReference<String>();
        AtomicReference<String> body = new AtomicReference<String>();

        final String store = System.getProperty("javax.net.ssl.trustStore");
        final String storePassword = System.getProperty("javax.net.ssl.trustStorePassword");
        final String storeType = System.getProperty("javax.net.ssl.trustStoreType");
        final String protocols = System.getProperty("https.protocols");
        final HostnameVerifier hostnameVerifier = HttpsURLConnection.getDefaultHostnameVerifier();
        HttpServer redirect = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        redirect.createContext("/destination", ex -> {
            redirected.incrementAndGet();
            ex.sendResponseHeaders(204, -1);
            ex.close();
        });
        redirect.start();
        HttpsServer tls12 = null;
        HttpsServer tls13 = null;
        try {
            System.setProperty("javax.net.ssl.trustStore", args[1]);
            System.setProperty("javax.net.ssl.trustStorePassword", "testonly");
            System.setProperty("javax.net.ssl.trustStoreType", "PKCS12");
            System.clearProperty("https.protocols");
            Java8TelemetryAgent.resetCountersForTest();

            tls12 = server(context, "TLSv1.2", requests, negotiated, auth, body, redirect.getAddress().getPort());
            int port = tls12.getAddress().getPort();

            // Inspect the policy without global configuration or real credentials.
            HttpsURLConnection unused = (HttpsURLConnection) endpoint("127.0.0.1", port, "/metrics").toURL().openConnection();
            LegacyTlsSocketFactory.configure(unused);
            try (SSLSocket socket = (SSLSocket) unused.getSSLSocketFactory().createSocket()) {
                String[] allowed = socket.getEnabledProtocols();
                check(allowed.length > 0, "No allowed protocols");
                for (String p : allowed) {
                    check("TLSv1.2".equals(p) || "TLSv1.3".equals(p), "Weak protocol enabled");
                }
                check("HTTPS".equals(socket.getSSLParameters().getEndpointIdentificationAlgorithm()), "No hostname verification");
            } finally { unused.disconnect(); }

            check(Java8TelemetryAgent.sendOnce(endpoint("127.0.0.1", port, "/metrics"), TOKEN, BODY) == 204,
                    "Trusted TLS 1.2 request failed");
            check("TLSv1.2".equals(negotiated.get()), "Wrong TLS 1.2 negotiation");
            check(("Bearer " + TOKEN).equals(auth.get()), "Wrong bearer");
            check(BODY.equals(body.get()), "Wrong payload");
            check(requests.get() == 1, "Unexpected request count");

            // A hosting app's permissive hostname override must not bypass the agent policy.
            HttpsURLConnection.setDefaultHostnameVerifier((host, session) -> true);
            check(Java8TelemetryAgent.sendOnce(endpoint("localhost", port, "/metrics"), TOKEN, BODY) == 0,
                    "Certificate hostname mismatch accepted");
            HttpsURLConnection.setDefaultHostnameVerifier(hostnameVerifier);
            check(requests.get() == 1, "Credentials sent after hostname mismatch");

            // The freshly generated certificate is not in the system trust store.
            System.clearProperty("javax.net.ssl.trustStore");
            System.clearProperty("javax.net.ssl.trustStorePassword");
            System.clearProperty("javax.net.ssl.trustStoreType");
            check(Java8TelemetryAgent.sendOnce(endpoint("127.0.0.1", port, "/metrics"), TOKEN, BODY) == 0,
                    "Untrusted certificate accepted");
            check(requests.get() == 1, "Credentials sent to untrusted peer");
            System.setProperty("javax.net.ssl.trustStore", args[1]);
            System.setProperty("javax.net.ssl.trustStorePassword", "testonly");
            System.setProperty("javax.net.ssl.trustStoreType", "PKCS12");

            System.setProperty("https.protocols", "TLSv1,TLSv1.2");
            check(Java8TelemetryAgent.sendOnce(endpoint("127.0.0.1", port, "/metrics"), TOKEN, BODY) == 0,
                    "Weak legacy protocol preference accepted");
            check("TLSv1,TLSv1.2".equals(System.getProperty("https.protocols")),
                    "Agent changed global preferences");
            check(requests.get() == 1, "Weak protocol configuration sent credentials");
            System.clearProperty("https.protocols");

            check(Java8TelemetryAgent.sendOnce(endpoint("127.0.0.1", port, "/redirect"), TOKEN, BODY) == 307,
                    "Unexpected redirect result");
            check(redirected.get() == 0, "Redirect forwarded the credential");
            check(Java8TelemetryAgent.sendOnce(URI.create("http://localhost:" + redirect.getAddress().getPort() + "/destination"),
                    TOKEN, BODY) == 0, "Invalid cleartext endpoint accepted");
            check(redirected.get() == 0, "Invalid endpoint sent credentials");

            boolean supports13;
            try (SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket()) {
                supports13 = Arrays.asList(socket.getEnabledProtocols()).contains("TLSv1.3");
            }
            if (supports13) {
                tls13 = server(context, "TLSv1.3", requests, negotiated, auth, body, redirect.getAddress().getPort());
                check(Java8TelemetryAgent.sendOnce(endpoint("127.0.0.1", tls13.getAddress().getPort(), "/metrics"),
                        TOKEN, BODY) == 204, "Trusted TLS 1.3 request failed");
                check("TLSv1.3".equals(negotiated.get()), "Wrong TLS 1.3 negotiation");
                check(requests.get() == 2, "Unexpected TLS 1.3 request count");
            }
            Java8TelemetryAgent.Health health = Java8TelemetryAgent.health();
            check(health.sentCount() == (supports13 ? 2 : 1), "Incorrect success count");
            check(health.failureCount() == 5, "Incorrect refusal count: " + health.failureCount());
            check(health.lastSuccessEpochMs() > 0, "No successful exchange timestamp");
            System.out.println("LEGACY_TLS_SMOKE_PASS TLS1.2=true TLS1.3=" + supports13
                    + " hostname=true trust=true redirect=true invalidEndpoint=true");
        } finally {
            if (tls13 != null) tls13.stop(0);
            if (tls12 != null) tls12.stop(0);
            redirect.stop(0);
            HttpsURLConnection.setDefaultHostnameVerifier(hostnameVerifier);
            restore("javax.net.ssl.trustStore", store);
            restore("javax.net.ssl.trustStorePassword", storePassword);
            restore("javax.net.ssl.trustStoreType", storeType);
            restore("https.protocols", protocols);
        }
    }

    private static void restore(String property, String value) {
        if (value == null) System.clearProperty(property); else System.setProperty(property, value);
    }
}
