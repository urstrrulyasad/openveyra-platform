package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class HeapDiagnosticCommandTest {
    @Test void refuseUnknownOptionsAndUninstalledWorkers() {
        var output = new ByteArrayOutputStream();
        var error = new ByteArrayOutputStream();
        String before = System.getProperty("openveyra.home");
        try {
            System.clearProperty("openveyra.home");
            for (String args : List.of("--isolated-heap", "--isolated-heap=12", "--isolated-heap 12 15 --pid 1",
                    "--pid 1 --isolated-heap 12 15", "--isolated-heap 11 10", "--isolated-heap 01 10",
                    "--isolated-heap 90 100 --json --json", "--isolated-heap synthetic-marker 10",
                    "--isolated-heap 90 100 --json")) {
                assertEquals(2, OpenVeyraCli.run(("diagnose "+args).split(" "), new PrintStream(output), new PrintStream(error)));
            }
            assertEquals(0,output.size());
            assertFalse(error.toString().contains("synthetic-marker"));
        } finally {
            if (before != null) System.setProperty("openveyra.home",before);
        }
    }
}
