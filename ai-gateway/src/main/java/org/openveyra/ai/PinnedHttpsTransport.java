package org.openveyra.ai;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.*;

/** Fixed-catalog HTTPS, DNS pinning and TLS hostname verification, with an absolute deadline. */
final class PinnedHttpsTransport {
    private static final int CAP = AiGateway.MAX_RESPONSE_BYTES;
    private static final ThreadPoolExecutor WORKERS = new ThreadPoolExecutor(4, 4, 0, TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(8), task -> {
        Thread thread = new Thread(task, "openveyra-ai-https");
        thread.setDaemon(true);
        return thread;
    }, new ThreadPoolExecutor.AbortPolicy());

    private PinnedHttpsTransport() {}

    static InetAddress selectAddress(InetAddress[] addresses) throws IOException {
        if (addresses == null || addresses.length == 0 || addresses.length > 64)
            throw new IOException("Provider address unavailable");
        for (InetAddress address : addresses)
            if (address == null || !AiGateway.publicAddress(address))
                throw new IOException("Nonpublic provider address");
        return addresses[0];
    }

    static byte[] call(AiGateway.ProviderConfig config, String key, byte[] body, Duration timeout)
            throws IOException, InterruptedException {
        var spec = AiGateway.validateConfig(config);
        if (spec.localOnly() || key == null || !key.matches("[!-~]{1,4096}") || body.length > CAP)
            throw new IOException("External transport input rejected");
        String host = config.endpoint().getHost();
        try (Socket raw = new Socket()) {
            Future<byte[]> pending;
            try {
                pending = WORKERS.submit(() -> {
                    // Exactly one resolution; the actual connect uses the verified address, not a host name.
                    InetAddress target = selectAddress(InetAddress.getAllByName(host));
                    if (Thread.currentThread().isInterrupted() || raw.isClosed()) throw new IOException("Cancelled");
                    raw.connect(new InetSocketAddress(target, 443), (int) Math.min(timeout.toMillis(), 2000));
                    raw.setSoTimeout((int) timeout.toMillis());
                    try (SSLSocket tls = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault())
                            .createSocket(raw, host, 443, true)) {
                        var params = tls.getSSLParameters();
                        params.setEndpointIdentificationAlgorithm("HTTPS");
                        params.setServerNames(List.of(new SNIHostName(host)));
                        params.setProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
                        tls.setSSLParameters(params);
                        tls.startHandshake(); // never send credentials before hostname/chain verification
                        String auth = switch (spec.authScheme()) {
                            case BEARER -> "Authorization: Bearer " + key;
                            case X_API_KEY -> "x-api-key: " + key;
                            case API_KEY_HEADER -> "api-key: " + key;
                            default -> throw new IOException("Unsupported provider authentication");
                        };
                        String extra = "anthropic".equals(spec.format()) ? "anthropic-version: 2026-10-21\r\n" : "";
                        String header = "POST " + config.endpoint().getRawPath() + " HTTP/1.1\r\nHost: " + host
                                + "\r\nConnection: close\r\nAccept: application/json\r\nAccept-Encoding: identity\r\n"
                                + "Content-Type: application/json\r\nContent-Length: " + body.length + "\r\n"
                                + extra + auth + "\r\n\r\n";
                        var out = tls.getOutputStream();
                        out.write(header.getBytes(StandardCharsets.US_ASCII));
                        out.write(body);
                        out.flush();
                        return readResponse(new BufferedInputStream(tls.getInputStream()));
                    }
                });
            } catch (RejectedExecutionException e) {
                throw new IOException("AI transport capacity reached");
            }
            try {
                return pending.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
            } catch (TimeoutException | ExecutionException e) {
                throw new IOException("External AI transport failed or exceeded deadline");
            } finally {
                pending.cancel(true);
            }
        }
    }

    /** Strict bounded HTTP/1.1 response framing; no redirect, decompression, or raw error propagation. */
    static byte[] readResponse(InputStream in) throws IOException {
        String status = line(in);
        if (!status.matches("HTTP/1\\.[01] 2[0-9]{2}( [ -~]*)?"))
            throw new IOException("AI provider rejected request");
        Map<String, String> headers = new HashMap<>();
        int total = status.length();
        for (int i = 0; ; i++) {
            String entry = line(in);
            total += entry.length() + 2;
            if (total > 32768 || i > 100) throw new IOException("Response header limit exceeded");
            if (entry.isEmpty()) break;
            int colon = entry.indexOf(':');
            if (colon < 1 || !entry.substring(0, colon).matches("[A-Za-z0-9!#$%&'*+.^_`|~-]+"))
                throw new IOException("Invalid response header");
            String name = entry.substring(0, colon).toLowerCase(Locale.ROOT);
            String value = entry.substring(colon + 1).trim();
            if (headers.putIfAbsent(name, value) != null &&
                    List.of("content-length", "transfer-encoding", "content-encoding").contains(name))
                throw new IOException("Ambiguous response framing");
        }
        if (!"identity".equalsIgnoreCase(headers.getOrDefault("content-encoding", "identity")))
            throw new IOException("Unsupported response encoding");
        String transfer = headers.get("transfer-encoding");
        String length = headers.get("content-length");
        if (transfer != null) {
            if (length != null || !"chunked".equalsIgnoreCase(transfer))
                throw new IOException("Ambiguous or unsupported response framing");
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            for (int chunks = 0; chunks <= CAP; chunks++) {
                String size = line(in);
                if (!size.matches("[0-9a-fA-F]{1,8}")) throw new IOException("Unsupported chunk framing");
                long count = Long.parseLong(size, 16);
                if (count > CAP - body.size()) throw new IOException("AI response byte cap exceeded");
                if (count == 0) {
                    // The supported providers do not require response trailers.
                    if (!line(in).isEmpty()) throw new IOException("Response trailers denied");
                    return body.toByteArray();
                }
                body.writeBytes(exact(in, (int) count));
                if (!line(in).isEmpty()) throw new IOException("Invalid chunk terminator");
            }
            throw new IOException("Response chunk limit exceeded");
        }
        if (length != null) {
            if (!length.matches("[0-9]{1,6}") || Integer.parseInt(length) > CAP)
                throw new IOException("AI response byte cap exceeded");
            return exact(in, Integer.parseInt(length));
        }
        byte[] bytes = in.readNBytes(CAP + 1);
        if (bytes.length > CAP) throw new IOException("AI response byte cap exceeded");
        return bytes;
    }

    private static byte[] exact(InputStream in, int count) throws IOException {
        byte[] bytes = in.readNBytes(count);
        if (bytes.length != count) throw new IOException("Truncated provider response");
        return bytes;
    }

    private static String line(InputStream in) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        for (int i = 0; i <= 8192; i++) {
            int b = in.read();
            if (b == '\r') {
                if (in.read() != '\n') throw new IOException("Invalid HTTP line");
                return bytes.toString(StandardCharsets.US_ASCII);
            }
            if (b < 32 || b > 126) throw new IOException("Invalid HTTP line");
            bytes.write(b);
        }
        throw new IOException("HTTP line too long");
    }
}
