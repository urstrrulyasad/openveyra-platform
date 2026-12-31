# Local telemetry delivery health

The optional Java agent provides local delivery-health counters without changing
the telemetry wire schema, adding export destinations, or collecting additional
application data. Counters are scoped to the current JVM and reset on JVM restart.

On JDK 17+, `org.openveyra.agent.TelemetryAgent.health()` returns an immutable
snapshot of:

- `sentCount`: completed sends receiving a 2xx response.
- `failureCount`: non-2xx responses, transport errors, interrupted requests,
  and sample collection failures.
- `lastStatusCode`: most recent HTTP status, or zero for a failure without
  an HTTP status (also zero before the first send).
- `lastSuccessEpochMs`: time of the latest successful response, or zero
  before the first success.

On JDK 8/11, the existing `Java8TelemetryAgent.sentCount()`,
`failureCount()`, `lastStatusCode()`, and `lastSuccessEpochMs()` accessors
provide the equivalent individual values. They are not a single atomic
snapshot. These are Java APIs for applications running with the corresponding
agent, not remote management endpoints.

The agents remain optional, use fixed-delay daemon scheduling, never follow
redirects, and preserve the configured HTTPS destination policy. Cleartext
HTTP is only allowed for literal loopback endpoints and explicitly bypasses
system proxies, protecting that local bearer credential from proxy routing.
The Java 17+ client closes unused response bodies immediately. No tokens,
endpoints, response bodies, or payloads are returned by the health API or
logged by the send loop. Health counters never cause application termination.

This is local delivery observability; it does not establish a performance
SLA or replace application health checks. OTLP export, Prometheus exposition,
additional memory-pool metrics, and overhead qualification are separate
requirements and are not established by this change.
