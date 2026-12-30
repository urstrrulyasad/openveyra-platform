import jdk.jfr.consumer.RecordingFile;
import jdk.jfr.consumer.RecordedEvent;
import java.nio.file.*;
import java.time.Duration;

/** Allowlisted JFR aggregates only: never emits event fields, stack traces or thread names. */
class JfrSummary {
    public static void main(String[] args) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("Expected one local JFR path");
        Path file = Path.of(args[0]);
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || Files.size(file) > 32L * 1024 * 1024)
            throw new IllegalArgumentException("Missing or oversized recording");
        long events=0, gc=0, pauses=0, pauseNanos=0, maxPause=0, samples=0, monitor=0, park=0;
        try (RecordingFile input = new RecordingFile(file)) {
            while (input.hasMoreEvents()) {
                if (++events > 2_000_000) throw new IllegalArgumentException("Event limit exceeded");
                RecordedEvent event=input.readEvent();
                switch(event.getEventType().getName()) {
                    case "jdk.GarbageCollection" -> gc++;
                    case "jdk.GCPhasePause" -> {
                        long ns=event.getDuration().toNanos();
                        if(ns >= 0) { pauses++; pauseNanos=Math.addExact(pauseNanos,ns); maxPause=Math.max(maxPause,ns); }
                    }
                    case "jdk.ExecutionSample", "jdk.NativeMethodSample" -> samples++;
                    case "jdk.JavaMonitorEnter" -> monitor++;
                    case "jdk.ThreadPark" -> park++;
                    default -> { }
                }
            }
        }
        System.out.printf("{\"events\":%d,\"gcEvents\":%d,\"gcPauseEvents\":%d,\"gcPauseTotalNs\":%d,\"maxGcPauseNs\":%d,\"executionSamples\":%d,\"monitorContentionEvents\":%d,\"threadParkEvents\":%d}%n",
            events,gc,pauses,pauseNanos,maxPause,samples,monitor,park);
    }
}
