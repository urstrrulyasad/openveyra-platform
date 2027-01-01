# Community read-only diagnostic workflows

The existing Studio Agents panel supports sequential and parallel execution
of one to six unique built-in diagnostic agents. Sequential remains the
default. The authenticated analysis endpoint accepts a final /parallel (or /sequential) path segment;
other values are rejected. The original route still defaults to sequential.
Query strings remain prohibited by the existing access filter. Each execution reads only the
selected tenant's latest two retained telemetry samples once and uses the
same immutable snapshot for every requested diagnostic.

Parallel work is admitted to a shared four-worker daemon pool with at most
24 queued actions. Each step independently authorizes READ_TELEMETRY against
a server-created scoped Sentinel token, checks the global stop predicate,
and runs a fixed built-in deterministic advisory. The result preserves the
requested plan order, not completion order. Worker admission or a five-second
collection deadline failure refuses the request and cancels pending work.
The deadline applies after the retained sample read, not to the entire HTTP
request. Cancellation of in-flight read-only computation is best effort.
There is no external AI or account requirement.

Studio exports sequential plans as schema version 1 for backwards
compatibility and parallel plans as schema version 2 with mode=parallel.
Import validates the exact allowed fields, step IDs, size and uniqueness;
it never executes the plan automatically and stores no runtime IDs,
credentials, network locations, executable code or arbitrary capabilities.

This is intentionally not a general-purpose parallel execution sandbox,
durable job scheduler, or protected-mutation workflow. Persistent approvals,
cross-process execution, branching and compensation for protected workflows
remain separate.
