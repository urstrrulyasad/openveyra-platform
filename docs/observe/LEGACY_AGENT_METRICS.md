# Java 8 and 11 optional telemetry

The separate dependency-free legacy agent keeps schema v1 as its default.
It now also accepts the same opt-ins as the modern agent:

- `-Dopenveyra.observe.memory.enabled=true`: non-heap, Metaspace and direct
  buffer MXBean measurements (schema v3; unavailable values use -1).
- `-Dopenveyra.observe.enabled=true`: reads the exact numeric operation
  snapshot from the local `org.openveyra.observe:type=Runtime` MBean or, if
  no such MBean is registered, the explicit legacy application hooks below
  (schema v2). Malformed snapshots are omitted in full; no extra attributes, application
  names, payloads, SQL text, or credentials are exported.
- Both available opt-ins produce schema v4.

These features do not automatically instrument legacy HTTP/JDBC/Kafka
frameworks, or add an external OTLP transport. Existing callers of
`sentCount()`, `failureCount()`, etc. continue to work, while `health()`
returns one immutable coherent snapshot from the atomic reference.

The hosted legacy-JVM gate runs the same optional metrics/health smoke on
actual Java 8 and 11 VMs. Installed development acceptance requests v3
memory telemetry from the bundled application JVM on every supported major.

## Opt-in operation timers without a custom MBean

Compile against the Java 8 agent JAR and start with that same JAR using
`-javaagent` and `-Dopenveyra.observe.enabled=true`. Use the system-loader
copy of `org.openveyra.agent.LegacyOperations`; do not shade a second copy
into a private application class loader. No framework plugin is required.
Configure the existing agent endpoint and token separately for delivery.

```java
import org.openveyra.agent.LegacyOperations;
import org.openveyra.agent.LegacyOperations.Kind;

// Wrap acquisition separately from JDBC work. The caller still closes resources.
try (Connection connection = LegacyOperations.call(Kind.POOL, () -> pool.getConnection());
     PreparedStatement query = connection.prepareStatement(sql);
     ResultSet rows = LegacyOperations.call(Kind.JDBC, () -> query.executeQuery())) {
    // Read rows normally.
}

// For a sender returning a CompletionStage, this returns the original future.
CompletableFuture<Void> sent = LegacyOperations.publish(() -> sender.sendAsync(record));
```

`call` measures synchronous HTTP, JDBC, POOL, KAFKA_PUBLISH or
KAFKA_CONSUME actions. Exceptions propagate unchanged and count as failures.
For an HTTP client that returns failures as status codes, use
`record(Kind.HTTP, System.nanoTime() - started, status >= 400)` **instead**
of wrapping the same call. `publish` counts acknowledgement, cancellation,
exceptional completion or submission failure without waiting or retrying.
Stages that refuse completion callbacks cannot be measured.

No hooks run automatically. Without a supplied MBean, the first recorded
operation enables the operation fields. Counters are process-lifetime
aggregates with the same bounded latency buckets as the modern agent;
disabling the property stops new recording and export, not counter retention.
A registered MBean takes precedence even when invalid; do not mix producers.
No MBean, connector or outbound connection is created by these hooks.

## Standard JDBC connection acquisition

Instead of wrapping every pool call separately, enable observation before
wiring the application and pass the following standard DataSource view to
consumers. Use the original pool to configure it, manage its lifecycle and
close it. The view is not a concrete vendor type and is not a serializable
pool replacement.

    DataSource measured = org.openveyra.agent.LegacyDataSource.wrap(pool);
    try (Connection connection = measured.getConnection()) {
        // Use the original connection as usual.
    }

Both standard getConnection overloads time acquisition only. A thrown
exception or null result counts as a failure. The view does not wrap
connections or statements, retry, record login arguments, or capture SQL.
It forwards JDBC settings, vendor unwrap requests and newer connection
builders. Calls through an unwrapped pool or a builder are not counted.
Do not also time these calls with Kind.POOL or combine the agent's local
counters with an external operation MBean. Acquisition latency differs from
the optional HikariCP active/idle/waiting gauges.

With observation disabled the factory returns the original pool. To turn
observation on later, wire the view again. Rewrapping the same view is
idempotent, and disabling the property stops new recording. No framework
auto-registration, additional runtime library or instrumentation of other
applications is required.

## HTTPS transport on legacy JVMs

The agent uses the JVM's normal trust store and HTTPS endpoint identity
verification, with a per-connection socket factory allowing only enabled TLS
1.2 and 1.3 protocols. It neither changes the application's TLS defaults nor
installs a permissive trust manager. An incompatible global
`https.protocols` preference makes the telemetry attempt fail open (no sample
is sent); the application continues. HTTPS redirects are not followed.
Certificate and hostname failures, malformed/cleartext non-loopback endpoints,
and protocol incompatibility enter the same transport failure counter.

The live legacy gate creates an ephemeral self-signed certificate/trust fixture and asserts
TLS 1.2 acceptance, TLS 1.3 when enabled by the provider, hostname mismatch
rejection even with a permissive global hostname verifier, untrusted
certificate rejection, incompatible protocol refusal, and no credential
forwarding on redirect. No production trust material is used or committed.

## Automatic local HikariCP pressure gauges

For applications on Java 8/11 or 17+ already using HikariCP and enabling its JMX
management beans (for example HikariCP `registerMbeans=true`), opt in with
`-Dopenveyra.observe.pool.enabled=true` on the monitored JVM. No HikariCP
library, remote JMX connector, additional endpoint, application hook or
bytecode rewrite is introduced by the agent. It reads only the platform
MBeanServer's HikariCP pool beans, not PoolConfig or arbitrary attributes.

The optional block contains only four integers: `hikariPools`,
`hikariActive`, `hikariIdle` and `hikariWaiting`, each representing
the aggregate across current local pools (up to 64). Gauges are sampled
separately and may reflect slightly different instants. They are not
completed acquisition counts, errors, latency, or maxima. No pool names,
credentials, JDBC URLs, or other metadata are emitted. Missing beans,
malformed attributes, mixed bean naming conventions or excessive totals
omit the entire block. The original operation and memory flags and
explicit MBean precedence are unchanged. When the gauges are present,
schema versions 5/6/7/8 extend versions 1/2/3/4 respectively; disabled
or unavailable gauges preserve the original schema. Use a collector
that supports those versions. The separate modern OTLP exporter keeps its
existing allowlist and does not forward the pool gauges.

Update the collector and Studio before enabling the option. Older collectors
reject unknown schemas, including the entire sample. No input schema flags
are inferred from pool names. A missing block means unavailable, not zero.
On Fleet, the connection section shows only the latest sample. The database
diagnostic can flag observed waiters even without JDBC timings; waiting
threads in one snapshot do not prove pool exhaustion.

The authenticated Prometheus endpoint exposes
**openveyra_fleet_hikari_reporting_instances**. When positive, the same
prefix also exports pools, active_connections, idle_connections and
waiting_threads. These label-free gauges sum the latest retained measurement
of each reporting JVM for the authenticated tenant. No previous value is
carried forward if the latest sample lacks pool data. Per JVM, each of the
three connection/thread gauges is capped at 1,000,000.
