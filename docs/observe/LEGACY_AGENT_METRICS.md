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
