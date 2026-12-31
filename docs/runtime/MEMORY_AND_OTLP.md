# Memory pools and optional local OTLP export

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
application metadata are sent. Older JDK 8/11 agents continue using v1.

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

The exporter accepts only literal IPv4/IPv6 loopback (with an explicit port)
and exactly the /v1/metrics path. There is no proxy, redirect, authentication
header, remote destination, retry queue or automatic cloud export. It sends
an OTLP/HTTP JSON ExportMetricsServiceRequest with a fixed set of JVM gauges,
a constant service name, and the random per-process service.instance.id
to separate JVM series. Unknown values are omitted. It never exports the
collector bearer credential, application data, hostnames, arbitrary labels
or raw provider responses. Request timeouts and failures do not stop ordinary
Java or its local telemetry. The response is not consumed; HTTP acceptance
is not proof that a receiver stored every data point.

The receiver is a separate process and can have its own outbound exporters.
For air-gapped operation, leave OTLP disabled or independently verify the
receiver's isolation. This is a local opt-in HTTP/JSON metrics exporter,
not a general OTLP SDK, OTLP/gRPC, tracing, logs, operation histograms, remote
collector support or a certified production performance claim.

## Verification

The source and integration tests exercise real MXBean samples, direct-buffer
allocation, authenticated v1/v2/v3/v4 ingestion, malformed fields, consistent
histograms, tenant-scoped persistent H2 scraping, browser-format validation,
and mock local OTLP/HTTP transport. The OTLP specification is documented at
https://opentelemetry.io/docs/specs/otlp/. A real OpenTelemetry Collector
interoperability test, production load and less-than-2-percent overhead
qualification remain required.
