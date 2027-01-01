package org.openveyra.security;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Path;

class PersistentAntiRollbackStoreTest {
    @TempDir Path temp;

    @Test void independentProcessesAndFailClosedState() throws Exception {
        AntiRollbackStoreSmoke.exercise(temp);
    }
}
