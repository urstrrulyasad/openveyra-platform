package org.openveyra.collector;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.openveyra.agents.CommunityDiagnostics;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** Portable Studio data, not a tool registry or a source of authorization. */
record CustomAgentPlan(String name, CommunityDiagnostics.Mode mode, List<String> steps, int maxSteps) {
    private static final int MAX = 4096;
    private static final ObjectMapper JSON = new ObjectMapper()
            .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    static CustomAgentPlan read(Path path) throws IOException {
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) || Files.size(path) > MAX)
            throw new IOException("Expected a small regular file");
        byte[] bytes;
        try (var in = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            bytes = in.readNBytes(MAX + 1);
        }
        if (bytes.length > MAX) throw new IOException("Oversized template");
        // ASCII subset only. No alternate encodings, BOM, escapes or hidden control characters.
        for (byte b : bytes) {
            if (b == '\n' || b == '\r' || b == '\t') continue;
            if (b < 32 || b > 126 || b == '\\') throw new IOException("Invalid template encoding");
        }
        var root = JSON.readTree(new String(bytes, StandardCharsets.US_ASCII));
        if (root == null || !root.isObject() || root.size() != 7
                || !"openveyra.custom-agent.v1".equals(root.path("format").textValue())
                || !"telemetry.read".equals(root.path("capability").textValue())
                || !root.path("maxSamples").isInt() || root.get("maxSamples").intValue() != 2
                || !root.path("maxSteps").isInt() || !root.path("name").isTextual()
                || !root.path("mode").isTextual() || !root.path("steps").isArray())
            throw new IOException("Unsupported template");
        String name = root.get("name").textValue();
        if (!name.matches("[A-Za-z0-9][A-Za-z0-9 _-]{0,47}") || name.endsWith(" "))
            throw new IOException("Invalid display name");
        int budget = root.get("maxSteps").intValue();
        var steps = root.get("steps");
        if (budget < 1 || budget > 6 || steps.isEmpty() || steps.size() > budget)
            throw new IOException("Invalid diagnostic budget");
        var ids = new ArrayList<String>();
        for (var step : steps) {
            if (!step.isTextual() || !CommunityDiagnostics.supportedAgents().contains(step.textValue())
                    || ids.contains(step.textValue())) throw new IOException("Invalid diagnostic step");
            ids.add(step.textValue());
        }
        return new CustomAgentPlan(name, CommunityDiagnostics.parseMode(root.get("mode").textValue()),
                List.copyOf(ids), budget);
    }
}
