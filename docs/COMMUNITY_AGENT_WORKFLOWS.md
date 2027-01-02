# Run Community diagnostic agents

Open Studio, connect using the collector's read token, and open **Agents**.
Select a monitored JVM. Add the desired agents in the order you want to run
them; use the Earlier and Later buttons to reorder the plan. Choose
**Run diagnostic workflow**.

If a refresh no longer lists the selected JVM exactly once, Studio clears
the selection and report without switching to a different JVM. Choose a
current instance explicitly. If fleet telemetry or the agent catalog is
unavailable, refresh before retrying. You can keep editing the draft or
remove unavailable steps. A late response from an invalidated run cannot
replace the report. Restoring the catalog does not automatically run a plan.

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

## Move a Studio plan into the local scheduler

In Studio → Agents, choose the primary agents and their order. Open
**Schedule locally**, select a 1–1440 minute interval and an optional
follow-up condition, and select the follow-up agents. **Export schedule**
downloads a separate openveyra.schedule.v1 template. It carries only agent
IDs, execution mode, interval and branch condition. No instance, name,
credentials, URL or execution permission travels with the file.

Review the template and bind it to an instance from your own local collector.
For example, replace INSTANCE_UUID with that instance's canonical UUID:

    openveyra manage flow import heap-watch INSTANCE_UUID openveyra-schedule.json
    openveyra manage flow list

The imported plan starts **paused**, even when a watcher is already running.
The import does not grant permission to execute a job. Confirm the listed
primary and follow-up steps, then explicitly resume the plan if intended:

    openveyra manage flow resume heap-watch

Use the local tick or watch command described above to run due work.
Import refuses duplicate names, additional properties, duplicate JSON keys,
unknown agents, malformed schedules, symlink files, and files over 4 KiB.
Existing v1/v2 workflow templates remain separate from scheduler imports.

### Edit a local schedule without removing it

Use a new file for each export. Only the interval, mode, diagnostic steps
and branch are portable. The schedule name, credentials, instance ID,
run history and activation state are never exported.

    openveyra manage flow export my-watch original.json
    openveyra manage flow pause my-watch
    openveyra manage flow replace my-watch INSTANCE_UUID edited.json
    openveyra manage flow list
    openveyra manage flow resume my-watch

Replace INSTANCE_UUID with the existing JVM ID. Save an edited copy of
original.json as edited.json. Replacement checks the binding and paused
state under lock, resets the new configuration to NEVER_RUN and keeps it
paused. A rejected edit leaves the stored plan intact. To restore the
original configuration, replace again using original.json before resuming.

### Keep a schedule after a JVM restart

The telemetry agent generates a new instance UUID at startup. A schedule
keeps its original binding, even if another JVM starts with the same name.
Confirm the new JVM and its recent sample in Fleet. To move an existing
schedule, first pause it and check the current target:

    openveyra manage flow pause my-watch
    openveyra manage flow list
    openveyra manage flow rebind my-watch OLD_UUID NEW_UUID
    openveyra manage flow list

Use distinct, full lowercase UUIDs. Rebind checks the paused state and old
UUID together under the watcher lock. It retains the interval, mode, steps
and branch but clears the old target's run time and outcome. It makes no
collector request, so it cannot verify that the new ID is online or belongs
to the intended application. Review the new binding before running
**openveyra manage flow resume my-watch**. Resume makes the plan immediately
due. A running watcher can then pick it up; otherwise use tick or watch.
To correct a mistake, keep the plan paused and repeat rebind using the
currently stored ID as OLD_UUID. No template can change an existing binding.

Studio Fleet also offers **Local schedule maintenance** on a selected JVM.
Use its recent local telemetry to prepare this same operator checklist.
Enter the exact name and previous UUID from your private CLI schedule list,
then select **Prepare schedule handoff**. Review and execute the separate
pause, list, rebind, list and optional resume commands yourself in the
schedule owner's OS account. The browser checks canonical inputs and a
unique local replacement with a retained sample no older than 15 minutes;
it cannot read your local schedules or verify the previous binding. Commands
disappear if the selected JVM changes, telemetry becomes unavailable or
stale, or you leave Fleet or disconnect. No commands, credentials, or
schedule state are sent by the browser. Use your version-specific installed
launcher where applicable (for example, openveyra-21 on Debian).
