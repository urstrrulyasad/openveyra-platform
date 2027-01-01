package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Path;

class UpdateStateCommandTest {
    @TempDir Path temp;

    @Test void explicitProvisioningStatusAndPermanentRevocation() throws Exception {
        UpdateStateCommandSmoke.exercise(temp);
    }
}
