package org.openveyra.ai;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.security.AuditLedger;

import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class ResourceEndpointTest {
    @TempDir Path temp;
    private static final String CUSTOM = "custom-openai-compatible";

    @Test void bindsPublicOriginModelAndKeysWithoutSendingNetworkTraffic() throws Exception {
        var store = new AiProfileStore(temp);
        var audit = new AuditLedger();
        var mapper = new ObjectMapper();
        var observations = List.of(new AiGateway.Observation(45, "heap_pressure", Map.of()));
        var hosts = Map.of("azure-openai", "team.openai.azure.com",
                "aws-bedrock", "bedrock-mantle.us-east-1.api.aws", CUSTOM, "ai.example.org");
        for (var entry : hosts.entrySet()) {
            String provider = entry.getKey(), host = entry.getValue();
            var pass = "mock-long-passphrase".toCharArray();
            store.configure(provider, "model-test", host, pass, "fake-only-key".toCharArray(), audit);
            var profile = store.unlock(provider, host, pass, audit);
            var config = profile.config();
            assertEquals("https://" + host + (provider.equals("azure-openai") ? "/openai" : "")
                    + "/v1/chat/completions", config.endpoint().toString());
            assertEquals("fake-only-key", profile.vault().getScopedInternal(provider, config.vaultSecretName()));
            String raw = Files.readString(temp.resolve(provider).resolve("profile.vault"));
            assertFalse(raw.contains(host));
            assertFalse(raw.contains("fake-only-key"));
            byte[] request = ProviderMessages.request(config, observations);
            assertEquals("model-test", mapper.readTree(request).get("model").asText());
            assertFalse(new String(request, StandardCharsets.UTF_8).contains("fake-only-key"));
            var body = mapper.createObjectNode();
            body.putArray("choices").addObject().put("finish_reason","stop").putObject("message")
                    .put("role","assistant").put("content","{\"orderedObservationIds\":[1]}");
            assertEquals("{\"orderedObservationIds\":[45]}", new String(
                    ProviderMessages.response(config, mapper.writeValueAsBytes(body), observations), StandardCharsets.UTF_8));
            for (String suffix : List.of("?key=bad", "#extra", "/other")) {
                var edited = new AiGateway.ProviderConfig(provider, URI.create(config.endpoint()+suffix),
                        config.model(), false, config.vaultSecretName(), 256);
                assertThrows(IllegalArgumentException.class, () -> AiGateway.validateConfig(edited));
            }
            var swapped = new AiGateway.ProviderConfig(provider, config.endpoint(), "different-model",
                    false, config.vaultSecretName(), 256);
            assertThrows(IllegalArgumentException.class, () -> AiGateway.validateConfig(swapped));
        }
        assertThrows(IllegalArgumentException.class, () -> store.unlock(CUSTOM, "other.example.org",
                "mock-long-passphrase".toCharArray(), audit));
    }

    @Test void refusesImplicitOrAmbiguousResources() {
        for (String host : List.of("127.0.0.1", "[::1]", "localhost", "a.local", "api.internal",
                "a.invalid", "a.com/path", "user@a.com", "a.com:443", "https://a.com", "a.com.",
                "a..com", "a-.com", "A.com", "a.com\r\nAuthorization:bad"))
            assertThrows(IllegalArgumentException.class, () -> ResourceEndpoint.resolve(CUSTOM, host));
        assertThrows(IllegalArgumentException.class, () -> ResourceEndpoint.resolve("azure-openai","a.openai.azure.com.example.org"));
        assertThrows(IllegalArgumentException.class, () -> ResourceEndpoint.resolve("aws-bedrock","bedrock-mantle.us-east-1.example.org"));
        assertThrows(IllegalArgumentException.class, () -> AiProfileStore.config("azure-openai","x"));
        assertThrows(IllegalArgumentException.class, () -> AiProfileStore.config("openai","x","other.example.org"));
    }
}
