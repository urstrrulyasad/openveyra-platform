package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import static org.junit.jupiter.api.Assertions.*;

class RuntimeInventoryCommandTest {
    @TempDir Path temp;

    @Test void correlatesSnapshotHashWithoutClaimingReachability() throws Exception {
        Path archive = temp.resolve("local.jar"), other = temp.resolve("other.jar"), inventory = temp.resolve("inventory.json");
        Files.writeString(archive, "synthetic archive bytes");
        Files.writeString(other, "different archive bytes");
        String digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(archive)));
        String entry = "{\"sha256\":\"" + digest + "\",\"loadedClassCount\":2}";
        Files.writeString(inventory, "{\"observedClasses\":5,\"unknownOriginClasses\":1,\"truncated\":true,\"archives\":[" + entry + "," + entry + "]}");
        var snapshot = RuntimeInventoryCommand.readSnapshot(inventory);
        assertEquals(4L, RuntimeInventoryCommand.correlate(archive, snapshot).loadedClassCount());
        assertNull(RuntimeInventoryCommand.correlate(other, snapshot).loadedClassCount());
        var result = new ByteArrayOutputStream();
        try (var print = new PrintStream(result)) {
            assertEquals(0, OpenVeyraCli.run(new String[]{"inventory", "correlate", "--snapshot", inventory.toString(),
                    "--archive", archive.toString(), "--archive", other.toString(), "--json"}, print, print));
        }
        String json = result.toString(java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(json.contains("\"snapshotAuthenticated\":false"));
        assertTrue(json.contains("\"vulnerabilityReachabilityEstablished\":false"));
        assertTrue(json.contains("\"reportedLoadedClassCount\":4"));
        assertTrue(json.contains("\"reportedLoadedClassCount\":null"));
        assertFalse(json.contains(temp.toString()));
    }

    @Test void rejectsMalformedUnboundedAndInconsistentSnapshot() throws Exception {
        Path inventory = temp.resolve("inventory.json");
        for (String raw : new String[]{
                "{\"observedClasses\":1,\"unknownOriginClasses\":0,\"truncated\":false,\"archives\":[]}",
                "{\"observedClasses\":1.0,\"unknownOriginClasses\":1,\"truncated\":false,\"archives\":[]}",
                "{\"observedClasses\":\"1\",\"unknownOriginClasses\":1,\"truncated\":false,\"archives\":[]}",
                "{\"observedClasses\":1,\"unknownOriginClasses\":1,\"truncated\":false,\"archives\":[],\"unknownField\":1}",
                "{\"observedClasses\":1,\"observedClasses\":1,\"unknownOriginClasses\":1,\"truncated\":false,\"archives\":[]}",
                " ".repeat(65_537)}) {
            Files.writeString(inventory, raw);
            assertThrows(java.io.IOException.class, () -> RuntimeInventoryCommand.readSnapshot(inventory));
        }
    }
}
