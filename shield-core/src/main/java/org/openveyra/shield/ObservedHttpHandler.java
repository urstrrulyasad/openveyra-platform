package org.openveyra.shield;

import com.sun.net.httpserver.HttpHandler;
import java.util.Objects;

/** Optional jdk.httpserver integration for synchronous handlers. No request fields are read. */
public final class ObservedHttpHandler {
    private ObservedHttpHandler() {}

    public static HttpHandler wrap(HttpHandler handler) {
        Objects.requireNonNull(handler);
        if (!RuntimeObservation.enabled()) return handler;
        return exchange -> {
            long start = RuntimeObservation.start();
            boolean failed = true;
            try {
                handler.handle(exchange);
                failed = false;
                try {
                    int status = exchange.getResponseCode();
                    failed = status < 0 || status >= 400;
                } catch (RuntimeException | LinkageError unavailable) {
                    // A custom exchange may not expose status; retain handler completion only.
                }
            } finally {
                RuntimeObservation.finish(RuntimeObservation.Kind.HTTP, start, failed);
            }
        };
    }
}
