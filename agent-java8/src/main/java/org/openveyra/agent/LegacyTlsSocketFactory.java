package org.openveyra.agent;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;

/** Per-connection TLS policy. Never modifies JVM-wide providers or trust configuration. */
final class LegacyTlsSocketFactory extends SSLSocketFactory {
    private final SSLSocketFactory delegate;

    private LegacyTlsSocketFactory(SSLSocketFactory delegate) {
        this.delegate = delegate;
    }

    static void configure(HttpsURLConnection connection) throws GeneralSecurityException {
        // The JDK HTTPS handler may apply this JVM property AFTER creating the socket.
        // Refuse an incompatible process-wide preference rather than allowing a downgrade
        // or silently changing another application's global TLS configuration.
        String requested = System.getProperty("https.protocols");
        if (requested != null) {
            for (String protocol : requested.split(",", -1)) {
                if (!permitted(protocol)) {
                    throw new GeneralSecurityException("Incompatible HTTPS protocol preference");
                }
            }
        }
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, null, null); // JSSE default trust; no permissive trust manager.
        connection.setSSLSocketFactory(new LegacyTlsSocketFactory(context.getSocketFactory()));
    }

    private static boolean permitted(String protocol) {
        return "TLSv1.2".equals(protocol) || "TLSv1.3".equals(protocol);
    }

    private Socket secure(Socket socket) throws IOException {
        try {
            if (!(socket instanceof SSLSocket)) throw new IOException("Expected a TLS socket");
            SSLSocket ssl = (SSLSocket) socket;
            List<String> protocols = new ArrayList<String>();
            // Respect provider-disabled protocols; never enable a protocol that JSSE
            // didn't already enable. TLS 1.3 is optional on legacy Java updates.
            for (String protocol : ssl.getEnabledProtocols()) {
                if (permitted(protocol)) protocols.add(protocol);
            }
            if (protocols.isEmpty()) throw new IOException("TLS 1.2 or later unavailable");
            SSLParameters parameters = ssl.getSSLParameters();
            parameters.setProtocols(protocols.toArray(new String[protocols.size()]));
            // Retain hostname checks even if the hosting app installed a permissive
            // JVM-wide HttpsURLConnection HostnameVerifier.
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            ssl.setSSLParameters(parameters);
            return ssl;
        } catch (IOException | RuntimeException failure) {
            try { socket.close(); } catch (IOException ignored) {}
            throw failure;
        }
    }

    @Override public String[] getDefaultCipherSuites() { return delegate.getDefaultCipherSuites(); }
    @Override public String[] getSupportedCipherSuites() { return delegate.getSupportedCipherSuites(); }
    @Override public Socket createSocket() throws IOException { return secure(delegate.createSocket()); }
    @Override public Socket createSocket(Socket socket, String host, int port, boolean close) throws IOException {
        return secure(delegate.createSocket(socket, host, port, close));
    }
    @Override public Socket createSocket(String host, int port) throws IOException {
        return secure(delegate.createSocket(host, port));
    }
    @Override public Socket createSocket(String host, int port, InetAddress local, int localPort) throws IOException {
        return secure(delegate.createSocket(host, port, local, localPort));
    }
    @Override public Socket createSocket(InetAddress host, int port) throws IOException {
        return secure(delegate.createSocket(host, port));
    }
    @Override public Socket createSocket(InetAddress host, int port, InetAddress local, int localPort) throws IOException {
        return secure(delegate.createSocket(host, port, local, localPort));
    }
}
