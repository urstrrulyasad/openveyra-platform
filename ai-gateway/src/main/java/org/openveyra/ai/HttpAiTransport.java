package org.openveyra.ai;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.ProxySelector;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** Bounded direct HTTP transport. No redirects, proxies, or unbounded body reads. */
public final class HttpAiTransport implements AiGateway.ProviderTransport {
    private final HttpClient client;
    private final Duration timeout;

    public HttpAiTransport() { this(Duration.ofSeconds(10)); }

    // Shorter bounded deadlines enable deterministic local transport tests.
    HttpAiTransport(Duration timeout) {
        if (timeout == null || timeout.toMillis() < 100 || timeout.compareTo(Duration.ofSeconds(10)) > 0)
            throw new IllegalArgumentException("Invalid AI deadline");
        this.timeout = timeout;
        this.client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(2))
                .proxy(ProxySelector.of(null))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    @Override
    public byte[] call(AiGateway.ProviderConfig config, String apiKeyOrNull, List<AiGateway.Observation> observations)
            throws IOException, InterruptedException {
        ProviderCatalog.ProviderSpec spec = AiGateway.validateConfig(config);
        List<AiGateway.Observation> safe = AiGateway.safeObservations(observations);
        if (spec.localOnly()) {
            if (apiKeyOrNull != null && !apiKeyOrNull.isBlank())
                throw new IOException("Local provider credential denied");
        } else {
            if (apiKeyOrNull == null || !apiKeyOrNull.matches("[!-~]{1,4096}"))
                throw new IOException("Provider credential unavailable");
            // DNS resolution and the actual TLS connection are pinned to the same validated address.
            byte[] body = ProviderMessages.request(config, safe);
            return ProviderMessages.response(config, PinnedHttpsTransport.call(config, apiKeyOrNull, body, timeout), safe);
        }

        byte[] body = ProviderMessages.request(config, safe);
        HttpRequest.Builder req = HttpRequest.newBuilder(config.endpoint())
                .timeout(timeout)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(body));

        // With ofInputStream(), the request can complete as soon as headers
        // arrive, leaving a hostile response body to block indefinitely.
        // Our subscriber's future completes only at EOF, with a hard byte cap.
        var pending = client.sendAsync(req.build(), info -> new LimitedBody());
        try {
            HttpResponse<byte[]> response = pending.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
            if (response.statusCode() < 200 || response.statusCode() >= 300)
                throw new IOException("AI provider rejected request");
            return ProviderMessages.response(config, response.body(), safe);
        } catch (TimeoutException e) {
            pending.cancel(true);
            throw new IOException("AI response deadline exceeded");
        } catch (InterruptedException e) {
            pending.cancel(true);
            throw e;
        } catch (ExecutionException e) {
            pending.cancel(true);
            throw new IOException("AI response did not complete within bounded transport");
        }
    }

    private static final class LimitedBody implements HttpResponse.BodySubscriber<byte[]> {
        private final CompletableFuture<byte[]> result = new CompletableFuture<>();
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private Flow.Subscription subscription;

        @Override public CompletionStage<byte[]> getBody() { return result; }
        @Override public void onSubscribe(Flow.Subscription s) {
            subscription = s;
            result.whenComplete((ignored, error) -> { if (result.isCancelled()) s.cancel(); });
            s.request(1);
        }
        @Override public void onNext(List<ByteBuffer> buffers) {
            if (result.isDone()) return;
            for (ByteBuffer buffer : buffers) {
                if (buffer.remaining() > AiGateway.MAX_RESPONSE_BYTES - bytes.size()) {
                    subscription.cancel();
                    result.completeExceptionally(new IOException("AI response byte cap exceeded"));
                    return;
                }
                byte[] batch = new byte[buffer.remaining()];
                buffer.get(batch);
                bytes.writeBytes(batch);
            }
            subscription.request(1);
        }
        @Override public void onError(Throwable error) { result.completeExceptionally(error); }
        @Override public void onComplete() { result.complete(bytes.toByteArray()); }
    }
}
