package org.openveyra.collector;

import org.openveyra.ai.AiGateway;
import org.openveyra.ai.ProviderCatalog;
import org.openveyra.security.PrivateStateFile;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

/**
 * Cooperative OS-user budget, not a billing meter. All local CLI processes
 * share one lock. Reserve before invoking and never refund an unknown outcome.
 */
final class LocalAiUsage {
    private static final int MAX_EVENTS = 64;
    private static final int DEFAULT_EXTERNAL_LIMIT = 20;
    private static final String VERSION = "OV_AI_USAGE_V1";
    private final PrivateStateFile file;
    private final Clock clock;

    enum Outcome { RESERVED, COMPLETED, FALLBACK, LIMIT_CHANGED, DENIED }
    record Event(long at, String provider, Outcome outcome, int amount) {}
    record Usage(LocalDate day, int limit, int externalCalls, long localCalls, List<Event> recent) {}
    static final class Exhausted extends IOException {}

    LocalAiUsage(Path profiles, Clock clock) {
        this.file = new PrivateStateFile(profiles.resolve("usage.state"), 16384);
        this.clock = clock;
    }

    Usage status() throws IOException {
        return file.exclusive(session -> read(session, clock.millis()));
    }

    Usage setLimit(int maximum) throws IOException {
        if (maximum < 0 || maximum > 1_000_000) throw new IllegalArgumentException("Invalid daily limit");
        return file.exclusive(session -> {
            long now = clock.millis();
            var usage = read(session, now);
            return save(session, new Usage(usage.day(), maximum, usage.externalCalls(), usage.localCalls(),
                    usage.recent()), new Event(now, "-", Outcome.LIMIT_CHANGED, maximum), false);
        });
    }

    AiGateway.TriageResult invoke(String provider, int outputTokens, Supplier<AiGateway.TriageResult> operation)
            throws IOException {
        boolean local = ProviderCatalog.get(provider).localOnly();
        if (outputTokens < 1 || outputTokens > 4096) throw new IllegalArgumentException("Invalid token limit");
        return file.exclusive(session -> {
            long now = clock.millis();
            var usage = read(session, now);
            if (!local && usage.externalCalls() >= usage.limit()) {
                save(session, usage, new Event(now, provider, Outcome.DENIED, 0), false);
                throw new Exhausted();
            }
            var pending = new Usage(usage.day(), usage.limit(),
                    local ? usage.externalCalls() : Math.incrementExact(usage.externalCalls()),
                    local ? Math.incrementExact(usage.localCalls()) : usage.localCalls(), usage.recent());
            var reserved = save(session, pending, new Event(now, provider, Outcome.RESERVED, outputTokens), false);
            // If the caller crashes or throws, the durable RESERVED entry is the evidence.
            var result = operation.get();
            var outcome = result.usedFallback() ? Outcome.FALLBACK : Outcome.COMPLETED;
            save(session, reserved, new Event(now, provider, outcome, outputTokens), true);
            return result;
        });
    }

    private Usage read(PrivateStateFile.Session session, long now) throws IOException {
        LocalDate today = day(now);
        byte[] bytes = session.read();
        if (bytes == null) return new Usage(today, DEFAULT_EXTERNAL_LIMIT, 0, 0, List.of());
        String raw = new String(bytes, StandardCharsets.US_ASCII);
        String[] rows = raw.split("\n", -1);
        if (rows.length < 2 || rows.length > MAX_EVENTS+1) throw new IOException("Invalid ledger size");
        String[] header = rows[0].split(" ", -1);
        if (header.length != 5 || !VERSION.equals(header[0])) throw new IOException("Invalid usage format");
        LocalDate date = LocalDate.parse(header[1]);
        int limit = Math.toIntExact(number(header[2], 1_000_000));
        int external = Math.toIntExact(number(header[3], 1_000_000));
        long local = number(header[4], Long.MAX_VALUE);
        List<Event> events = new ArrayList<>();
        long last = 0;
        for (int n = 1; n < rows.length; n++) {
            var fields = rows[n].split(" ", -1);
            if (fields.length != 4) throw new IOException("Malformed activity");
            long at = number(fields[0], Long.MAX_VALUE);
            if (at < last || at > now || day(at).isAfter(date)) throw new IOException("Invalid ledger clock");
            last = at;
            Outcome type = Outcome.valueOf(fields[2]);
            int amount = Math.toIntExact(number(fields[3], type == Outcome.LIMIT_CHANGED ? 1_000_000 : 4096));
            if (type == Outcome.LIMIT_CHANGED) {
                if (!"-".equals(fields[1])) throw new IOException("Invalid limit event");
            } else {
                ProviderCatalog.get(fields[1]);
                if ((type == Outcome.DENIED) != (amount == 0)) throw new IOException("Invalid reservation");
            }
            events.add(new Event(at, fields[1], type, amount));
        }
        if (today.isBefore(date) || !day(last).equals(date)) throw new IOException("Invalid ledger day");
        if (!date.equals(today)) return new Usage(today, limit, 0, 0, List.copyOf(events));
        return new Usage(date, limit, external, local, List.copyOf(events));
    }

    private static LocalDate day(long at) {
        if (at <= 0) throw new IllegalArgumentException("Invalid clock");
        return java.time.Instant.ofEpochMilli(at).atZone(ZoneOffset.UTC).toLocalDate();
    }

    private static long number(String text, long max) throws IOException {
        if (!text.matches("0|[1-9][0-9]{0,18}")) throw new IOException("Invalid count");
        long value = Long.parseLong(text);
        if (value > max) throw new IOException("Count out of range");
        return value;
    }

    private static Usage save(PrivateStateFile.Session file, Usage usage, Event event, boolean replace)
            throws IOException {
        var recent = new ArrayList<>(usage.recent());
        if (replace) recent.remove(recent.size()-1);
        recent.add(event);
        if (recent.size() > MAX_EVENTS) recent.remove(0);
        var data = new StringBuilder(VERSION).append(' ').append(usage.day()).append(' ')
                .append(usage.limit()).append(' ').append(usage.externalCalls()).append(' ').append(usage.localCalls());
        for (var row : recent) data.append('\n').append(row.at()).append(' ').append(row.provider())
                .append(' ').append(row.outcome()).append(' ').append(row.amount());
        file.write(data.toString().getBytes(StandardCharsets.US_ASCII));
        return new Usage(usage.day(), usage.limit(), usage.externalCalls(), usage.localCalls(), List.copyOf(recent));
    }
}
