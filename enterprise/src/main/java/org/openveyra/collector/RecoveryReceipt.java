package org.openveyra.collector;

import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.PrintStream;
import java.util.LinkedHashMap;

/** Success-only local handoff. The identifier selects authenticated content, not a credential or permission. */
final class RecoveryReceipt {
    enum Action { H2_BACKUP, H2_VERIFY, H2_CHECK, H2_RESTORE, H2_UPGRADE_COPY,
        CONFIG_BACKUP, CONFIG_VERIFY, CONFIG_RESTORE }
    private enum Selection { CREATED, PINNED, UNPINNED }
    private RecoveryReceipt() {}

    static void write(PrintStream out, Action action, String snapshotId) throws IOException {
        boolean backup = action == Action.H2_BACKUP || action == Action.CONFIG_BACKUP;
        if (snapshotId != null && !snapshotId.matches("[a-f0-9]{64}")
                || snapshotId == null && (backup || action.name().startsWith("CONFIG_")))
            throw new IOException("Invalid receipt identifier");
        var fields = new LinkedHashMap<String,Object>();
        fields.put("schemaVersion",1);
        fields.put("kind","openveyra-recovery-receipt");
        fields.put("action",action.name());
        fields.put("selection",(backup ? Selection.CREATED : snapshotId == null ? Selection.UNPINNED : Selection.PINNED).name());
        // Null means the caller did not independently pin an H2 snapshot. Never invent an ID.
        fields.put("snapshotId",snapshotId);
        out.println(new ObjectMapper().writeValueAsString(fields));
    }
}
