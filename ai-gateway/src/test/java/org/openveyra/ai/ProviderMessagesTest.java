package org.openveyra.ai;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class ProviderMessagesTest {
    private final ObjectMapper json = new ObjectMapper();
    private final List<AiGateway.Observation> observations = List.of(
            new AiGateway.Observation(1987654321, "heap_pressure", Map.of("secret_metric", 123456L)),
            new AiGateway.Observation(37, "deadlock", Map.of()));

    private static AiGateway.ProviderConfig config(String id) {
        var spec = ProviderCatalog.get(id);
        return new AiGateway.ProviderConfig(id, spec.defaultEndpoint(), "test-model", spec.localOnly(),
                spec.localOnly() ? null : "vault_key", 256);
    }

    @Test
    void buildsProviderSpecificMessagesWithOrdinalIdsAndNoMetricsOrTools() throws Exception {
        for (String id : List.of("openai", "anthropic", "gemini", "deepseek", "xai", "mistral",
                "groq", "openrouter", "ollama", "lm-studio", "llama-cpp")) {
            byte[] body = ProviderMessages.request(config(id), observations);
            var root = json.readTree(body);
            String wire = new String(body, StandardCharsets.UTF_8);
            assertFalse(wire.contains("1987654321"), id);
            assertFalse(wire.contains("secret_metric"), id);
            assertFalse(wire.contains("123456"), id);
            assertFalse(wire.contains("vault_key"), id);
            assertFalse(root.has("tools"), id);
            assertFalse(root.has("tool_choice"), id);
            assertFalse(root.path("stream").asBoolean(true), id);
            var messages = root.path("messages");
            var payload = json.readTree(messages.get(messages.size()-1).path("content").asText());
            assertEquals(1, payload.get(0).path("id").asInt());
            assertEquals(2, payload.get(1).path("id").asInt());
            assertEquals("heap_pressure", payload.get(0).path("signal").asText());
            if (id.equals("ollama")) {
                assertEquals(256, root.path("options").path("num_predict").asInt());
                assertEquals("json", root.path("format").asText());
            } else if (id.equals("openai")) {
                assertEquals(256, root.path("max_completion_tokens").asInt());
                assertFalse(root.path("store").asBoolean(true));
            } else {
                assertEquals(256, root.path("max_tokens").asInt());
            }
        }
    }

    @Test
    void acceptsOnlyCompletedTextMessagesAndRestoresOriginalIds() throws Exception {
        String output = "{ \"orderedObservationIds\" : [2, 1] }";
        for (String id : List.of("openai", "gemini", "lm-studio", "llama-cpp", "ollama", "anthropic")) {
            byte[] wire = envelope(id, output, false);
            byte[] decoded = ProviderMessages.response(config(id), wire, observations);
            assertEquals("{\"orderedObservationIds\":[37,1987654321]}", new String(decoded, StandardCharsets.UTF_8));
        }
        for (String id : List.of("openai", "ollama", "anthropic")) {
            assertThrows(IOException.class, () -> ProviderMessages.response(config(id), envelope(id, output, true), observations));
            for (String bad : List.of(
                    "{\"orderedObservationIds\":[1,1]}",
                    "{\"orderedObservationIds\":[1,37]}",
                    "{\"orderedObservationIds\":[1.0,2]}",
                    "{\"orderedObservationIds\":[1,2],\"command\":\"execute\"}",
                    "{\"orderedObservationIds\":[1,2],\"orderedObservationIds\":[2,1]}",
                    "{\"orderedObservationIds\":[1,2]} {}",
                    "```json\n{\"orderedObservationIds\":[1,2]}\n```")) {
                assertThrows(IOException.class, () -> ProviderMessages.response(config(id), envelope(id, bad, false), observations), bad);
            }
        }
    }

    @Test
    void deniesUnfinishedMessagesDuplicateEnvelopeKeysAndExcessiveNesting() throws Exception {
        String valid = "{\"orderedObservationIds\":[2,1]}";
        var openai = json.readTree(envelope("openai", valid, false));
        ((com.fasterxml.jackson.databind.node.ObjectNode)openai.path("choices").get(0)).put("finish_reason", "length");
        assertThrows(IOException.class, () -> ProviderMessages.response(config("openai"), json.writeValueAsBytes(openai), observations));
        var ollama = json.readTree(envelope("ollama", valid, false));
        ((com.fasterxml.jackson.databind.node.ObjectNode)ollama).put("done", false);
        assertThrows(IOException.class, () -> ProviderMessages.response(config("ollama"), json.writeValueAsBytes(ollama), observations));
        assertThrows(IOException.class, () -> ProviderMessages.response(config("ollama"),
                "{\"done\":true,\"done\":false}".getBytes(StandardCharsets.UTF_8), observations));
        String deep = "[".repeat(20) + "0" + "]".repeat(20);
        assertThrows(IOException.class, () -> ProviderMessages.response(config("ollama"),
                deep.getBytes(StandardCharsets.UTF_8), observations));
        for (String id : List.of("azure-openai", "aws-bedrock", "custom-openai-compatible"))
            assertThrows(IllegalArgumentException.class, () -> ProviderMessages.request(config(id), observations));
    }

    @Test
    void rejectsNonUtf8EnvelopesAndInvalidBytesEvenInIgnoredMetadata() throws Exception {
        String valid = "{\"orderedObservationIds\":[2,1]}";
        for (String provider : List.of("ollama", "lm-studio", "llama-cpp", "anthropic")) {
            byte[] wire = envelope(provider, valid, false);
            String text = new String(wire, StandardCharsets.UTF_8);
            byte[] utf16 = text.getBytes(StandardCharsets.UTF_16);
            assertThrows(IOException.class, () -> ProviderMessages.response(config(provider), utf16, observations));
            byte[] bom = ("\uFEFF" + text).getBytes(StandardCharsets.UTF_8);
            assertThrows(IOException.class, () -> ProviderMessages.response(config(provider), bom, observations));
            // An otherwise valid message with malformed UTF-8 in unrelated envelope metadata.
            byte[] prefix = "{\"ignored\":\"".getBytes(StandardCharsets.UTF_8);
            byte[] suffix = ("\"," + text.substring(1)).getBytes(StandardCharsets.UTF_8);
            byte[] invalid = java.util.Arrays.copyOf(prefix, prefix.length + 2 + suffix.length);
            invalid[prefix.length] = (byte)0xC3;
            invalid[prefix.length+1] = (byte)0x28;
            System.arraycopy(suffix,0,invalid,prefix.length+2,suffix.length);
            assertThrows(IOException.class, () -> ProviderMessages.response(config(provider), invalid, observations));
        }
    }

    private byte[] envelope(String id, String content, boolean maliciousToolCall) throws IOException {
        var root = json.createObjectNode();
        switch (ProviderCatalog.get(id).format()) {
            case "ollama" -> {
                root.put("done", true).put("done_reason", "stop");
                var msg = root.putObject("message").put("role", "assistant").put("content", content);
                if (maliciousToolCall) msg.putArray("tool_calls").addObject().put("name", "execute");
            }
            case "openai" -> {
                var choice = root.putArray("choices").addObject().put("finish_reason", "stop");
                var msg = choice.putObject("message").put("role", "assistant").put("content", content);
                if (maliciousToolCall) msg.putObject("function_call").put("name", "execute");
            }
            case "anthropic" -> {
                root.put("type", "message").put("role", "assistant").put("stop_reason", "end_turn");
                var blocks = root.putArray("content");
                blocks.addObject().put("type", "text").put("text", content);
                if (maliciousToolCall) blocks.addObject().put("type", "tool_use").put("name", "execute");
            }
            default -> throw new IOException("Unsupported fixture");
        }
        return json.writeValueAsBytes(root);
    }
}
