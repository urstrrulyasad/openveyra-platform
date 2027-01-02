package org.openveyra.cli;

import org.openveyra.security.AuditLedger;
import org.openveyra.security.IsolatedHeapDiagnostic;
import org.openveyra.security.SentinelEngine;
import java.io.PrintStream;
import java.time.Instant;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;
import java.io.IOException;

final class HeapDiagnosticCommand {
    private HeapDiagnosticCommand() {}

    static int run(String[] args, PrintStream out, PrintStream err) {
        var console = System.console();
        return run(args, out, err, console == null ? null : () -> console.readPassword("Collector read token: "));
    }

    record Sample(long used, long maximum, Long receivedAt) {}

    static Sample sample(String[] args, Supplier<char[]> prompt) throws IOException {
        int count = args.length;
        if (count > 0 && "--json".equals(args[count-1])) count--;
        if (count < 2 || !"--isolated-heap".equals(args[1])) throw new IllegalArgumentException();
        if (count == 4 && args[2].matches("0|[1-9][0-9]{0,15}") && args[3].matches("[1-9][0-9]{0,15}"))
            return new Sample(Long.parseLong(args[2]), Long.parseLong(args[3]), null);
        if ((count == 6 || count == 8) && "--instance".equals(args[2]) && "--port".equals(args[4])
                && args[5].matches("[1-9][0-9]{0,4}")) {
            Long requested = null;
            if (count == 8) {
                if (!"--received-at".equals(args[6]) || !args[7].matches("[1-9][0-9]{0,15}"))
                    throw new IllegalArgumentException();
                requested = Long.parseLong(args[7]);
            }
            var selected = ObservedJvm.read(args[3], Integer.parseInt(args[5]), requested, prompt);
            if (selected.max() < 1) throw new IOException("Heap limit unavailable");
            return new Sample(selected.used(), selected.max(), selected.receivedAt());
        }
        throw new IllegalArgumentException();
    }

    static int run(String[] args, PrintStream out, PrintStream err, Supplier<char[]> prompt) {
        try {
            Sample input = sample(args, prompt);
            boolean json = "--json".equals(args[args.length-1]);
            var ledger = new AuditLedger();
            var gate = new SentinelEngine(ledger, true);
            // One local invocation, one capability, no deserialized credentials or external tools.
            var token = new SentinelEngine.ScopedToken(UUID.randomUUID().toString(), "local-heap",
                    Set.of(SentinelEngine.Capability.READ_TELEMETRY), Instant.now().plusSeconds(30),
                    UUID.randomUUID().toString(), 1);
            var report = new IsolatedHeapDiagnostic(gate, ledger).analyze(token, input.used(), input.maximum());
            if (!ledger.verifyIntegrity()) throw new SecurityException();
            String source = input.receivedAt() == null ? "operator-sample" : "tenant-telemetry";
            if (json) out.printf(java.util.Locale.ROOT,
                    "{\"source\":\"%s\",%s\"isolated\":true,\"heapPercent\":%d,\"pressure\":\"%s\",\"advisoryOnly\":true}%n",
                    source, input.receivedAt() == null ? "" : "\"receivedAtEpochMs\":" + input.receivedAt() + ",",
                    report.percent(), report.pressure());
            else {
                if (input.receivedAt() != null) out.println("Collector sample received: " + Instant.ofEpochMilli(input.receivedAt()));
                out.println("Isolated heap sample: " + report.percent() + "% " + report.pressure() + " (advisory only)");
            }
            return 0;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (Exception | LinkageError refused) {
            // No secret, native output, path, or untrusted option is included in diagnostics.
        }
        err.println("Heap sample unavailable, invalid, not authorized, or installed isolation unavailable. No fallback.");
        return 2;
    }
}
