package org.openveyra.cli;

import org.openveyra.security.AuditLedger;
import org.openveyra.security.IsolatedHeapDiagnostic;
import org.openveyra.security.SentinelEngine;
import java.io.PrintStream;
import java.time.Instant;
import java.util.Set;
import java.util.UUID;

final class HeapDiagnosticCommand {
    private HeapDiagnosticCommand() {}

    static int run(String[] args, PrintStream out, PrintStream err) {
        boolean json = args.length == 5 && "--json".equals(args[4]);
        if ((args.length != 4 && !json) || !"--isolated-heap".equals(args[1])
                || !args[2].matches("0|[1-9][0-9]{0,15}") || !args[3].matches("[1-9][0-9]{0,15}")) {
            err.println("Expected diagnose --isolated-heap <used-bytes> <max-bytes> [--json]");
            return 2;
        }
        try {
            var ledger = new AuditLedger();
            var gate = new SentinelEngine(ledger, true);
            // One local invocation, one capability, no deserialized credentials or external tools.
            var token = new SentinelEngine.ScopedToken(UUID.randomUUID().toString(), "local-heap",
                    Set.of(SentinelEngine.Capability.READ_TELEMETRY), Instant.now().plusSeconds(30),
                    UUID.randomUUID().toString(), 1);
            var report = new IsolatedHeapDiagnostic(gate, ledger).analyze(token, Long.parseLong(args[2]), Long.parseLong(args[3]));
            if (!ledger.verifyIntegrity()) throw new SecurityException();
            if (json) out.printf(java.util.Locale.ROOT,
                    "{\"source\":\"operator-sample\",\"isolated\":true,\"heapPercent\":%d,\"pressure\":\"%s\",\"advisoryOnly\":true}%n",
                    report.percent(), report.pressure());
            else out.println("Isolated heap sample: " + report.percent() + "% " + report.pressure() + " (advisory only)");
            return 0;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (Exception | LinkageError refused) {
            // No secret, native output, path, or untrusted option is included in diagnostics.
        }
        err.println("Heap sample invalid, not authorized, or installed isolation unavailable. No fallback.");
        return 2;
    }
}
