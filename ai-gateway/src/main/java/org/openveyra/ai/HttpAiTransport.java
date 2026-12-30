package org.openveyra.ai;

import java.io.IOException;
import java.io.InputStream;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Bounded, redirect-free HTTP/HTTPS transport for BYOAI providers.
 * Enforces connect/read timeouts, strict 64 KiB streaming response cap, and provider-specific auth headers.
 * Note: caller (AiGateway) enforces Sentinel authorization, Banking Mode, and Shield SSRF checks first.
 */
public final class HttpAiTransport implements AiGateway.ProviderTransport {
    private final HttpClient client;

    public HttpAiTransport() {
        this.client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(2))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    @Override
    public byte[] call(AiGateway.ProviderConfig config, String apiKeyOrNull, List<AiGateway.Observation> observations)
            throws IOException, InterruptedException {
        ProviderCatalog.ProviderSpec spec = ProviderCatalog.all().getOrDefault(
                config.providerId(),
                new ProviderCatalog.ProviderSpec(config.providerId(), config.endpoint(), config.localOnly(),
                        apiKeyOrNull == null ? ProviderCatalog.AuthScheme.NONE : ProviderCatalog.AuthScheme.BEARER, "openai"));

        String obsJson = observations.stream()
                .map(o -> "{\"id\":" + o.id() + ",\"signal\":\"" + o.signal().replaceAll("[^a-zA-Z0-9_]", "") + "\"}")
                .collect(Collectors.joining(",", "[", "]"));
        String body = "{\"model\":\"" + config.model().replaceAll("[^a-zA-Z0-9_./:-]", "") +
                "\",\"stream\":false,\"observations\":" + obsJson + "}";

        HttpRequest.Builder req = HttpRequest.newBuilder(config.endpoint())
                .timeout(Duration.ofSeconds(10))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));

        if (apiKeyOrNull != null && !apiKeyOrNull.isBlank()) {
            switch (spec.authScheme()) {
                case X_API_KEY -> req.header("x-api-key", apiKeyOrNull);
                case API_KEY_HEADER -> req.header("api-key", apiKeyOrNull);
                case BEARER -> req.header("Authorization", "Bearer " + apiKeyOrNull);
                default -> {}
            }
        }

        HttpResponse<InputStream> resp = client.send(req.build(), HttpResponse.BodyHandlers.ofInputStream());
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IOException("AI provider rejected request with HTTP " + resp.statusCode());
        }
        try (InputStream in = resp.body()) {
            byte[] data = in.readNBytes(AiGateway.MAX_RESPONSE_BYTES + 1);
            if (data.length > AiGateway.MAX_RESPONSE_BYTES) {
                throw new IOException("AI response exceeded 64 KiB cap");
            }
            return data;
        }
    }
}
