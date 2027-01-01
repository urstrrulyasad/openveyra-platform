package org.openveyra.collector;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.openveyra.agents.CommunityDiagnostics;
import org.openveyra.flow.DiagnosticSchedule;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/** Templates carry no endpoint, identity, execution authority, credentials or raw commands. */
record ScheduleTemplate(int minutes, CommunityDiagnostics.Mode mode, List<String> steps,
                        DiagnosticSchedule.Trigger condition, List<String> followUp) {
    private static final int MAX = 4096;
    private static final ObjectMapper JSON = new ObjectMapper()
            .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    static ScheduleTemplate read(Path file) throws IOException {
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || Files.size(file) > MAX)
            throw new IOException("Expected a small regular file");
        try (var input = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            byte[] bytes = input.readNBytes(MAX + 1);
            if (bytes.length > MAX) throw new IOException("Oversized schedule");
            JsonNode root = JSON.readTree(bytes);
            if (root == null || !root.isObject() || root.size() != 6
                    || !"openveyra.schedule.v1".equals(root.path("format").textValue())
                    || !root.path("intervalMinutes").isInt()
                    || !root.path("mode").isTextual() || !root.path("condition").isTextual())
                throw new IOException("Unsupported schedule");
            return new ScheduleTemplate(root.get("intervalMinutes").intValue(),
                    CommunityDiagnostics.parseMode(root.get("mode").textValue()),
                    agents(root.path("steps")), DiagnosticSchedule.Trigger.valueOf(root.get("condition").textValue()),
                    agents(root.path("followUp")));
        }
    }

    private static List<String> agents(JsonNode ids) throws IOException {
        if (!ids.isArray() || ids.size() > CommunityDiagnostics.supportedAgents().size())
            throw new IOException("Invalid agents");
        var result = new ArrayList<String>();
        for (JsonNode id : ids) {
            if (!id.isTextual() || !CommunityDiagnostics.supportedAgents().contains(id.textValue()))
                throw new IOException("Unknown agent");
            result.add(id.textValue());
        }
        return List.copyOf(result);
    }

    void savePaused(DiagnosticSchedule schedule, String name, UUID instance) throws IOException {
        // The scheduler independently validates names, IDs, duplicates, branches and intervals.
        schedule.importPaused(name, instance, steps, mode, condition, followUp, minutes);
    }
}
