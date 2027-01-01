# Memory pools and optional OTLP export

The Java 17+ telemetry agent can collect bounded, numeric non-heap, metaspace
and direct-buffer measurements using standard JVM MXBeans. No application
code change, heap dump, remote JMX connector, external AI provider or license
is required. The ordinary v1/v2 telemetry format is unchanged by default.

## Enable memory pools

On a JVM already configured with the OpenVeyra agent and authenticated
collector, add this optional JVM property:

```text
-Dopenveyra.observe.memory.enabled=true
```

Use OpenVeyra collectors and Studio that support version 3 (memory only) and
version 4 (memory and the existing v2 operation metrics). The property is
opt-in so a new agent can continue sending v1/v2 to an older collector.
The latest sample in Studio shows current non-heap and metaspace used,
committed, and maximum memory plus direct-buffer memory, capacity and count.
Unavailable values are represented by -1 and displayed as unavailable,
not zero. The strict collector schema accepts only the nine defined numeric
fields and rejects inconsistent ranges or extra fields. No pool names or
application metadata are sent. Java 8/11 agents also support the numeric memory and operation opt-ins; OTLP export remains a Java 17+ feature.

Prometheus now reports fixed-cardinality fleet totals and reporting-instance
counts for each memory field. Only the latest retained sample in the
authenticated tenant contributes; missing and unknown values are excluded.

## Optional OTLP/HTTP JSON

No OTLP receiver is bundled, needed or contacted by default. If a trusted
local OTLP/HTTP receiver already runs, explicitly set the following environment
variable on the monitored application process in addition to its configured
OpenVeyra telemetry endpoint and token:

```text
OPENVEYRA_OTLP_ENDPOINT=http://127.0.0.1:4318/v1/metrics
```

Local HTTP export accepts only literal IPv4/IPv6 loopback (with an explicit port)
and exactly the /v1/metrics path. There is no proxy, redirect, authentication
header, retry queue or automatic cloud export. It sends
an OTLP/HTTP JSON ExportMetricsServiceRequest with a fixed set of JVM gauges,
a constant service name, and the random per-process service.instance.id
to separate JVM series. Unknown values are omitted. It never exports the
collector bearer credential, application data, hostnames, arbitrary labels
or raw provider responses. Request timeouts and failures do not stop ordinary
Java or its local telemetry. The response is not consumed; HTTP acceptance
is not proof that a receiver stored every data point.

## Approved HTTPS receiver (optional)

Remote OTLP is disabled unless the local JVM operator explicitly supplies all
four settings below. Banking Mode defaults to refusing remote egress:

```text
OPENVEYRA_BANKING_MODE=false
OPENVEYRA_OTLP_REMOTE_ENABLED=true
OPENVEYRA_OTLP_APPROVED_ORIGIN=https://otel.example.internal:4318
OPENVEYRA_OTLP_ENDPOINT=https://otel.example.internal:4318/v1/metrics
```

Use a real trusted receiver under your control. The origin must match the
endpoint's HTTPS authority exactly (including explicit port); the approval has
no path and the endpoint must have exactly /v1/metrics. Userinfo, query,
fragment, ambiguous host/port syntax, other paths or a missing/invalid
approval are refused without a request. TLS 1.2/1.3 and normal JVM trust and
HTTPS hostname validation are enforced. Use the JVM trust store for an
authorized private CA; certificate checks cannot be bypassed by this feature.
No proxy, redirects, primary collector bearer token or custom authorization
headers are used. A receiver must accept this limited TLS server-authenticated
metrics interface; custom provider auth, mTLS setup, remote discovery and
automatic fallback are not supplied. The approved host is an operator policy,
not an untrusted agent/model input; its DNS and certificate management remain
the operator's responsibility.

The receiver is a separate process and can have its own outbound exporters.
For air-gapped operation, leave OTLP disabled or independently verify a local
receiver's isolation. This remains an optional HTTP/JSON metrics exporter,
not a general OTLP SDK, OTLP/gRPC, tracing, logs, operation histograms or a
certified production performance claim.

## Verification

The source and integration tests exercise real MXBean samples, direct-buffer
allocation, authenticated v1/v2/v3/v4 ingestion, malformed fields, consistent
histograms, tenant-scoped persistent H2 scraping, browser-format validation,
and mock local OTLP/HTTP transport. The OTLP specification is documented at
https://opentelemetry.io/docs/specs/otlp/. A real version-fixed local OpenTelemetry Collector interoperability test has passed (PR #73). The new HTTPS policy smoke uses an ephemeral trusted local TLS receiver to validate default denial, origin matching, TLS acceptance, wrong-host/untrusted-certificate refusal and redirect/credential isolation. Production load and less-than-2-percent overhead qualification remain required; no external receiver is necessary for Community operation.
