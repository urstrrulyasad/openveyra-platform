package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Path;

class JdkSelectionStateTest {
    @TempDir Path temp;
    @Test void atomicAndConcurrentSelectionRollback() throws Exception {
        JdkSelectionStateSmoke.exercise(temp);
    }
}
