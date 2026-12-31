# Authenticated Prometheus metrics

A standard Prometheus text exposition is available at
`GET /api/v1/metrics/prometheus` on both the local development collector and
the installed H2/PostgreSQL collector. It uses the same **read-only** bearer
credential and host/origin rules as the inventory API. In OIDC deployments the
`openveyra.read` scope and authenticated tenant are required. The ingest
credential cannot scrape. No exporter or outbound network connection is started,
and Community users do not need Prometheus to use the platform.

Each scrape includes only the latest retained sample for each instance in that
tenant. It does not expose UUIDs, hostnames, names, paths, tenant labels, tokens,
application data, or per-instance series. All series are fixed-cardinality
gauges: membership may change, JVMs may restart, and sums may decrease.

- `openveyra_fleet_instances`: number of retained instances
- `openveyra_fleet_heap_used_bytes`, `openveyra_fleet_heap_committed_bytes`
- `openveyra_fleet_heap_max_known_bytes`, `openveyra_fleet_heap_max_reporting_instances`
- `openveyra_fleet_live_threads`, `openveyra_fleet_gc_collections`,
  `openveyra_fleet_gc_collection_seconds`
- `openveyra_fleet_process_cpu_known_seconds`, `openveyra_fleet_process_cpu_reporting_instances`

Optional v3/v4 memory measurements add nine fixed-name totals and nine
matching reporting-instance gauges: non-heap and metaspace used, committed,
maximum, and direct-buffer used, capacity, and count. See
[Memory pools and optional local OTLP export](MEMORY_AND_OTLP.md).

Unknown heap maximum and process CPU measurements are excluded from their
respective sums, with reporting-instance gauges to distinguish partial coverage.
The persistent collector queries only the latest retained row per instance,
audits the read, and limits scrapes independently (two per tenant per second,
twenty globally per second). Configure a normal scrape interval of at least
15 seconds. Use a private bearer credentials file, for example:

```yaml
scrape_configs:
  - job_name: openveyra-local
    metrics_path: /api/v1/metrics/prometheus
    scrape_interval: 15s
    authorization:
      type: Bearer
      credentials_file: /path/to/private/read-token
    static_configs:
      - targets: ['127.0.0.1:18021']
```

Use the installed edition's actual port. For a remote collector, use the
deployment's validated HTTPS/OIDC configuration, not cleartext HTTP or the
ingest token. This endpoint only reads existing telemetry; it does not
itself perform OTLP export or establish production overhead qualification.
