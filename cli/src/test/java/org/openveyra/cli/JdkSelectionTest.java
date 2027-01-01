package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Path;

class JdkSelectionTest {
    @TempDir Path temp;
    @Test void realApplicationJdkSelectionAndRun() throws Exception { JdkSelectionSmoke.exercise(temp); }
}
