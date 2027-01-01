package org.openveyra.flow;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Path;

class DiagnosticScheduleTest {
    @TempDir Path temp;
    @Test void persistentBranchPauseFailureAndExclusiveAdmission() throws Exception {
        DiagnosticScheduleSmoke.exercise(temp);
    }
}
