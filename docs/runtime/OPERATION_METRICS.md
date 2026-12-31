# Application operation metrics (Java 17+)

OpenVeyra Observe supports a privacy-first, opt-in aggregate telemetry extension.
Ordinary Java execution and existing version-1 telemetry are unchanged. The
extension is independent of AI providers and has no license requirement.

## Enable for supported applications

Use `-Dopenveyra.observe.enabled=true` on the monitored application JVM before
the observation class is first loaded, and the existing OpenVeyra telemetry
agent with its configured collector endpoint. Put the Shield integration JAR
and its security-core dependency on the application classpath. For a JDBC
connection already using `ShieldJdbcDriver.wrap` or the configured
`jdbc:openveyra:` driver, actual statement execution (including batch execution)
is measured automatically. Statement preparation, adding batch items, and SQL
rejected by Shield before execution are not counted as executed statements.

For supported explicitly integrated HTTP, connection-acquisition and Kafka
operations, use the fixed observation API. For example:

```java
long began = RuntimeObservation.start();
boolean failed = true;
try {
    result = existingApplicationOperation();
    failed = false;
} finally {
    RuntimeObservation.finish(RuntimeObservation.Kind.HTTP, began, failed);
}
```

For asynchronous operations capture elapsed nanoseconds using a monotonic
clock and call `RuntimeObservation.record(kind, elapsedNanoseconds, failed)`
on completion. Define failure at the integration boundary (for example, a
failed HTTP response or completed exceptional future). Never pass request
metadata. The only accepted categories are HTTP, JDBC, pool acquisition,
Kafka publish and Kafka consume. The API does not automatically intercept
arbitrary frameworks or enable a remote JMX connector.

## What is collected

Per process and category: operation count, failed operation count, aggregate
elapsed microseconds, maximum elapsed microseconds and disjoint latency
buckets (≤1 ms, >1–10 ms, >10–100 ms, >100–1000 ms, >1000 ms). Studio shows
process-lifetime count, errors, mean/max latency and approximate p95 range.
It does not claim exact percentiles. Zero observations are not evidence that
all frameworks have been instrumented. Counters use bounded JavaScript-safe
integers; very long samples are capped at 24 hours, and samples that would
overflow the counter budget are skipped.

No routes, hosts, identifiers beyond the existing random JVM instance ID,
SQL text/bind values, message contents, exception text/classes, or arbitrary
labels are captured. The local MBean exposes only fixed numeric fields.
Telemetry version 2 (or version 4 when memory metrics are also enabled) is
accepted only with the complete numeric allowlist and consistent
histogram/count values. Legacy v1 remains supported. The maximum
ingest body remains 4096 bytes. Use the existing authenticated collector
configuration; no new endpoint or remote egress is added.

## Verify

`mvn -B clean verify`, then `bash scripts/test-observe.sh` exercises
the actual Java sample producer, authenticated HTTP collector, backward
compatibility, concurrency, rejected malformed telemetry, and real embedded H2
JDBC executions including batch and an error. Studio unit tests cover v2
validation and the approximate percentile display.

## Limits

The extension is Java 17+ only. HTTP, pool and Kafka require explicit
integration, not zero-configuration framework instrumentation. No distributed
tracing, JDK 8/11 operation metrics, or qualified <2% overhead claim is made.
[Prometheus](PROMETHEUS_EXPORT.md) exposes JVM fleet gauges, and
[optional local OTLP](MEMORY_AND_OTLP.md) exports only JVM gauges, not these
operation histograms. An application already
controlling its own JVM can forge its local metrics; a telemetry producer is
not a security trust root.
