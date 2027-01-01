package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Path;

class OfflineUpdateCommandTest {
    @TempDir Path temp;

    @Test void actualSignedUpdateVerificationAndCreateOnlyStaging() throws Exception {
        OfflineUpdateSmoke.exercise(temp);
    }
}
