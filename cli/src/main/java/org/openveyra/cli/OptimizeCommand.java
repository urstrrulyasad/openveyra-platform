package org.openveyra.cli;

import org.openveyra.cli.ObservedJvm.Measurement;
import java.io.PrintStream;
import java.lang.management.ManagementFactory;
import java.util.HashSet;
import java.util.Locale;
import java.util.UUID;
import java.util.function.Supplier;

/** Fixed local read endpoint, never changes JVM flags or guesses target information. */
final class OptimizeCommand {
    private OptimizeCommand() {}
    static int run(String[] args, PrintStream out, PrintStream err) {
        var console = System.console();
        return run(args, out, err, console == null ? null : () -> console.readPassword("Collector read token: "));
    }

    static int run(String[] args, PrintStream out, PrintStream err, Supplier<char[]> prompt) {
        if (args.length > 1 && "--compare".equals(args[1])) return TuningComparison.run(args, out, err);
        try {
            boolean json = false, self = false;
            String id = null;
            int port = 0;
            var seen = new HashSet<String>();
            for (int i = 1; i < args.length; i++) {
                String flag = args[i];
                if (!seen.add(flag)) throw new IllegalArgumentException();
                switch (flag) {
                    case "--json" -> json = true;
                    case "--self" -> self = true;
                    case "--instance" -> {
                        if (++i >= args.length || !UUID.fromString(args[i]).toString().equals(args[i]))
                            throw new IllegalArgumentException();
                        id = args[i];
                    }
                    case "--port" -> {
                        if (++i >= args.length || !args[i].matches("[0-9]{1,5}")) throw new IllegalArgumentException();
                        port = Integer.parseInt(args[i]);
                        if (port < 1 || port > 65535) throw new IllegalArgumentException();
                    }
                    default -> throw new IllegalArgumentException();
                }
            }
            if ((id == null) != (port == 0) || self && id != null) throw new IllegalArgumentException();
            Measurement measurement;
            if (id == null) {
                var memory = ManagementFactory.getMemoryMXBean().getHeapMemoryUsage();
                long gc = 0;
                boolean knownGc = false;
                for (var bean : ManagementFactory.getGarbageCollectorMXBeans()) {
                    long value = bean.getCollectionTime();
                    if (value >= 0) { gc += value; knownGc = true; }
                }
                if (!knownGc) gc = -1;
                measurement = new Measurement(memory.getUsed(), memory.getMax(), gc,
                        ManagementFactory.getRuntimeMXBean().getUptime(),
                        ManagementFactory.getThreadMXBean().getThreadCount(),
                        (long) ManagementFactory.getOperatingSystemMXBean().getAvailableProcessors(), null);
            } else {
                measurement = ObservedJvm.read(id, port, prompt);
            }
            report(measurement, id, json, out);
            return 0;
        } catch (Exception denied) {
            err.println("Optimization advice unavailable. Check arguments, local collector access and retained target sample.");
            return 2;
        }
    }

    private static String pct(long numerator, long denominator) {
        return denominator <= 0 || numerator < 0 ? "null" : String.format(Locale.ROOT,"%.1f",100.0 * numerator / denominator);
    }
    private static void report(Measurement m, String id, boolean json, PrintStream out) {
        String heap = pct(m.used(), m.max()), gc = pct(m.gcMs(), m.uptime());
        String advice = !gc.equals("null") && m.gcMs() >= 0.05 * m.uptime()
                ? "Lifetime GC time ratio is elevated; inspect GC logs and benchmark heap or collector options supported by the application JDK."
                : !heap.equals("null") && m.used() >= 0.8 * m.max()
                ? "Heap occupancy is high; inspect allocation rate and benchmark heap sizing."
                : "Review time-series evidence and benchmark before proposing any flags; a single sample cannot establish workload health.";
        if (heap.equals("null") || gc.equals("null")) advice = "Some measurements are unavailable. " + advice;
        if (json) {
            out.printf(Locale.ROOT,
                    "{\"source\":\"%s\",\"target\":\"%s\",\"receivedAtEpochMs\":%s,\"autoMutation\":false,"
                    + "\"measured\":{\"heapUsedPct\":%s,\"gcTimePct\":%s,\"liveThreads\":%d,\"processors\":%s},\"recommendation\":\"%s\"}%n",
                    id == null ? "mxbean-live" : "tenant-telemetry", id == null ? "self" : id,
                    m.receivedAt(), heap, gc, m.threads(), m.processors(), advice);
        } else {
            out.println("Target             : " + (id == null ? "CLI JVM (self)" : id + " (retained sample at " + java.time.Instant.ofEpochMilli(m.receivedAt()) + ")"));
            out.printf("Measured heap / lifetime GC : %s / %s (threads=%d)%n",
                    heap.equals("null") ? "unavailable" : heap + "%", gc.equals("null") ? "unavailable" : gc + "%", m.threads());
            out.println("Auto-mutation      : disabled");
            out.println("Recommendation     : " + advice);
        }
    }
}
