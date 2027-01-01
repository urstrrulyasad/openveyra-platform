package org.openveyra.shield;

import java.util.Objects;
import java.util.concurrent.CompletionStage;
import java.util.function.Consumer;
import java.util.function.Supplier;

/** Kafka integration without a client dependency. No topic, record or exception is stored. */
public final class ObservedMessaging {
    private ObservedMessaging() {}

    /** Time until acknowledgement, exceptional completion or cancellation; preserve the original future. */
    public static <F extends CompletionStage<?>> F publish(Supplier<F> send) {
        Objects.requireNonNull(send);
        if (!RuntimeObservation.enabled()) return send.get();
        long start = RuntimeObservation.start();
        F stage;
        try {
            stage = send.get();
        } catch (RuntimeException | Error failure) {
            RuntimeObservation.finish(RuntimeObservation.Kind.KAFKA_PUBLISH, start, true);
            throw failure;
        }
        if (stage == null) {
            RuntimeObservation.finish(RuntimeObservation.Kind.KAFKA_PUBLISH, start, true);
            return null;
        }
        try {
            stage.whenComplete((ignored, failure) ->
                    RuntimeObservation.finish(RuntimeObservation.Kind.KAFKA_PUBLISH, start, failure != null));
        } catch (RuntimeException | LinkageError unsupported) {
            // A nonstandard stage may reject observers. Never retry an already-submitted send.
        }
        return stage;
    }

    /** Time a synchronous record listener; exception propagation and offset handling are unchanged. */
    public static <T> Consumer<T> listener(Consumer<T> handler) {
        Objects.requireNonNull(handler);
        if (!RuntimeObservation.enabled()) return handler;
        return record -> {
            long start = RuntimeObservation.start();
            boolean failed = true;
            try {
                handler.accept(record);
                failed = false;
            } finally {
                RuntimeObservation.finish(RuntimeObservation.Kind.KAFKA_CONSUME, start, failed);
            }
        };
    }
}
