# Run Community diagnostic agents

Open Studio, connect using the collector's read token, and open **Agents**.
Select a monitored JVM. Add the desired agents in the order you want to run
them; remove and re-add one to change its order. Choose **Run diagnostic workflow**.

You can create a reusable, named workflow from the allowed built-in agents.
Enter a workflow name and choose **Export workflow** to save a small JSON
template locally. Choose **Import workflow file** to load it on this or another
OpenVeyra installation. The template stores only a schema version, name and
ordered built-in agent IDs. It contains no read token, instance ID, runtime data
or execution authority; the selected instance and authorization remain local
to the active session. Imported templates are checked against the fixed
allowlist and currently available telemetry agents, and never run automatically.
Studio never saves the template or credentials to browser storage. Do not put
sensitive information in workflow names. A malformed, oversized or arbitrary
tool/code template is refused without replacing the current plan.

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

The HTTP API is read-only. It does not grant a telemetry reader the ability
to save schedules, install tools or initiate protected actions.

## Persistent local schedules (Community CLI)

The same installed management runtime supports OS-user-local scheduling, with
no additional service, Node.js or database dependency. For example:

```
openveyra manage flow create heap-watch <instance-uuid> 5 sequential jvm-diagnostic ATTENTION memory-analysis,gc-analysis
openveyra manage flow list
openveyra manage flow watch 8080
openveyra manage flow pause heap-watch
openveyra manage flow resume heap-watch
openveyra manage flow remove heap-watch
```

Replace the UUID with a real monitored instance. A newly created schedule or
resumed schedule is immediately due. Interval is 1–1440 minutes, and at most
32 schedules can exist for one OS user. Optional branches are `ATTENTION`,
`INSUFFICIENT_DATA`, `ANY_FINDING`, or `ALWAYS`; omitting the branch runs only
the primary plan. Each stage selects only the six registered telemetry agents
and can run sequentially or in parallel. A denied, malformed, incomplete or
failed primary response never triggers a branch.

`tick <port>` runs one due schedule and exits; `watch <port>` is an explicit
foreground loop (stop with Ctrl+C). Both require a hidden prompt for the plain
local collector read token. Enter the port of the trusted local OpenVeyra
collector only. Requests are fixed to 127.0.0.1, with no redirect, proxy,
remote endpoint, or OIDC credential persistence. Every execution is authorized
by the collector from that bearer, including tenant-scoped sample access.
No token, metric values, raw diagnostic output or executable handler is
persisted. The scheduler is not a privileged service and is not auto-started.

State lives in the current user's `~/.openveyra/workflows/schedules.state`
with owner-only file permissions, atomic replacement and a stable file lock.
Before any request, the scheduler records RUNNING and the next due time. A
crash may leave RUNNING (outcome unknown); once due, the next execution
can proceed without replaying missed intervals. An ordinary failure records
FAILED and stops the foreground worker. Pause/remove cannot race with an
active worker: busy commands fail and can be retried after it finishes.
This is same-OS-user state, not cryptographic anti-rollback, distributed
exactly-once execution, or cross-tenant delegation. Privileged workflows,
unattended secret provisioning, and custom executable actions remain
unavailable.
