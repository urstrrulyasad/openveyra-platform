# Java 8 and 11 optional telemetry

The separate dependency-free legacy agent keeps schema v1 as its default.
It now also accepts the same opt-ins as the modern agent:

- `-Dopenveyra.observe.memory.enabled=true`: non-heap, Metaspace and direct
  buffer MXBean measurements (schema v3; unavailable values use -1).
- `-Dopenveyra.observe.enabled=true`: reads the exact numeric operation
  snapshot from the local `org.openveyra.observe:type=Runtime` MBean, only if
  an application provides that compatible MBean (schema v2). A malformed or
  unavailable snapshot is omitted in full; no extra attributes, application
  names, payloads, SQL text, or credentials are exported.
- Both available opt-ins produce schema v4.

These features do not automatically instrument legacy HTTP/JDBC/Kafka
frameworks, or add an external OTLP transport. Existing callers of
`sentCount()`, `failureCount()`, etc. continue to work, while `health()`
returns one immutable coherent snapshot from the atomic reference.

The hosted legacy-JVM gate runs the same optional metrics/health smoke on
actual Java 8 and 11 VMs. Installed development acceptance requests v3
memory telemetry from the bundled application JVM on every supported major.
