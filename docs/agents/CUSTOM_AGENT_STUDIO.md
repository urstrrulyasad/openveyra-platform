# Community Custom Agent Studio

In Studio, connect to your collector and open **Agents → Custom Agent Studio**.
The editor composes a local, declarative definition from the six supported
built-in telemetry analyzers. Choose a name, execution order/mode, and the
maximum number of steps (1–6); select the analyzers and export once valid.
This is distinct from the executable diagnostic workflow above it.

A definition can be reopened by importing its JSON file. A rejected import
leaves the previous draft intact. The file is never uploaded; no browser
storage is used. Leaving the Agents tab or disconnecting clears the draft.
Avoid sensitive names. The custom editor does not execute, install, schedule
or invoke any tool or network endpoint, and has no access to CLI privileges.

The exported openveyra-custom-agent.json contains exactly these seven fields:

```json
{
  "format": "openveyra.custom-agent.v1",
  "name": "Heap Watch",
  "mode": "parallel",
  "steps": ["jvm-diagnostic", "memory-analysis"],
  "maxSteps": 2,
  "maxSamples": 2,
  "capability": "telemetry.read"
}
```

Both validation and export require a nonempty ASCII name (1–48 characters,
starting with an alphanumeric, allowing spaces, underscores and hyphens, and
no trailing space), one or more unique supported IDs, exact keys and
fixed telemetry.read capability, sequential or parallel mode, and a
step budget of 1–6 no smaller than the selected step count. Only the fixed
two retained samples are supported. Imported files are strict UTF-8,
limited to 4096 bytes, with no BOM, duplicate keys, escaped values,
fractional or exponent-number representations, or extra properties.
No executable code, prompt, endpoint, credentials, instance ID, runtime data,
tool registration or permission travels with the file.

To inspect the definition through the installed Community CLI:

```
openveyra manage flow validate-agent openveyra-custom-agent.json
```

To run it explicitly against the local trusted collector, substitute the
monitored JVM UUID and collector port; the CLI will prompt for the read token:

```
openveyra manage flow run-agent openveyra-custom-agent.json INSTANCE_UUID PORT
```

For a paused local schedule, choose a name and interval in minutes:

```
openveyra manage flow import-agent NAME INSTANCE_UUID MINUTES openveyra-custom-agent.json
openveyra manage flow list
```

Review the schedule before explicitly resuming it. The step budget is a
definition-validation limit, not a CPU, memory or wall-clock guarantee.
The existing collector admission, authorization and read-only diagnostic
limits continue to apply. The editor is not the arbitrary-code custom SDK
or an untrusted-agent process sandbox.
