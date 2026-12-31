# Run Community diagnostic agents

Open Studio, connect using the collector's read token, and open **Agents**.
Select a monitored JVM. Add the desired agents in the order you want to run
them; remove and re-add one to change its order. Choose **Run diagnostic workflow**.

Six built-in agents analyze real, retained telemetry:

| Agent | Evidence | Result |
| --- | --- | --- |
| JVM Diagnostic | Current uptime, heap and threads | Heap pressure and a runtime summary |
| GC Analysis | Two consecutive samples with increasing uptime and monotonic GC counters | Interval aggregate GC time, collection count and advisory threshold |
| Memory Analysis | Current heap, optional memory pools, preceding sample | Heap utilization and growth observations |
| Thread Analysis | Live thread count and preceding sample | Thread growth; not a deadlock detector |
| Spring Boot Diagnostic | Opt-in HTTP operation counters | Lifetime counts, mean and maximum duration, error rate |
| Database Diagnostic | Opt-in JDBC operation counters | Lifetime counts, mean and maximum duration, error rate |

Unknown limits, reset counters, unavailable optional instrumentation and a lack
of sufficient history are reported as insufficient evidence, not zero values or
a clean bill of health. The thresholds are advisory only. They do not change JVM
settings, run JFR, attach to a JVM, modify data or invoke any AI provider.

The other three built-in catalog definitions (Java Security, Dependency
Analysis and Java Migration) need archive evidence; use the existing local
`openveyra scan --file application.jar` inventory command and optionally
`--osv-db` for advisory matching. These three are not runnable as telemetry
agents in Studio yet.

## Authorized read-only API

`GET /api/v1/platform/diagnostics/<instance-uuid>/<agent-id[,agent-id...]>`
accepts the same read credential as the Fleet API. The special plan `all`
runs all six telemetry agents. Plans are strictly allowlisted (maximum six,
no duplicate IDs), read-only, and rate-limited. The server obtains the tenant
from the authenticated identity, loads at most two retained samples of that
tenant/instance, and authorizes each built-in step through request-scoped
Sentinel and FlowEngine. The local kill-switch policy is checked before
loading and at every step. The database records an `agent-analysis` tenant
read event; the per-invocation Sentinel chain is verified and its integrity
result returned. The response never contains model prompts, tokens, raw
thread dumps, application payloads or SQL statements.

The plan is an ordered, on-demand workflow, not an arbitrary script or
network-capable extension. It is intentionally not persisted or scheduled.
Custom executable agents and unattended/privileged orchestration require
additional secure registration, isolation and authorization work.
