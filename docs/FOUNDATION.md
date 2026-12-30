# Foundation implementation (OV-001/002/003)

**Update:** the local collector and static console are now merged; see [Quickstart](QUICKSTART.md). The Spring Boot and Angular enterprise implementations remain planned.

## First increment

An original, dependency-free Java instrumentation agent samples JVM management beans and sends JSON metrics to an explicitly configured HTTP endpoint. It is not a JVM replacement or production collector. No external endpoint is configured by default.

Run on a full JDK (17+):
```sh
bash scripts/test-agent.sh
mvn -B clean verify
```

Agent JAR: `agent/target/openveyra-agent-0.1.0-SNAPSHOT.jar` after Maven packaging.

```sh
export OPENVEYRA_ENDPOINT=https://your-collector.example/metrics
# Set OPENVEYRA_TOKEN via your deployment secret store (do not commit it).
export OPENVEYRA_INTERVAL_SECONDS=10
java -javaagent:agent/target/openveyra-agent-0.1.0-SNAPSHOT.jar -jar your-app.jar
```

HTTP is permitted only for literal loopback addresses for local development. HTTPS uses normal JVM trust validation and redirects are disabled. Required bearer token comes from the environment. No telemetry is transmitted unless endpoint and token are explicitly provided. Sampling runs in a daemon executor with one request at a time, 2-second connect timeout, 3-second request timeout, and no retry queue. Startup fails open if configuration is invalid. Errors are currently suppressed to protect host applications and avoid token disclosure; agent health/error counters remain planned.

## Telemetry schema v1
| Field | Type / meaning |
|---|---|
| schemaVersion | integer, 1 |
| instanceId | local random UUID per process |
| timestampEpochMs | sample wall-clock time |
| uptimeMs | JVM uptime |
| heapUsedBytes, heapCommittedBytes, heapMaxBytes | heap memory; -1 means unavailable for max |
| liveThreads | live Java thread count |
| gcCollections, gcCollectionTimeMs | cumulative sums of supported GC MXBeans; zero may mean unavailable or no GC |
| processCpuTimeNs | cumulative CPU time; -1 if unsupported |

GC collection time is not pause duration; do not infer p99 GC latency. No thread dumps, hostnames, business data, configuration or class names are sent. A future collector must validate schema, authenticate and authorize tenant access, apply bounded ingestion and retention.

## Architecture decisions
- Keep JDK distribution and custom runtime research isolated from Apache-2.0 original platform modules. Retain upstream OpenJDK GPL and Classpath Exception notices where applicable. No proprietary code.
- Instrumentation initially targets Java 17 bytecode; qualify Java 17/21/25 on real JDKs. Support Java 8/11 only after separate compatibility design.
- Use JMX baseline first; JFR and OpenTelemetry integration are later increments. Prefer measured evidence over performance claims.
- Spring Boot collector and Angular console remain planned; test receiver in tests/ is not a production service.
- No auto-tuning, external telemetry, sensitive dumps or model execution by default.
- Threats: forged telemetry, token theft, endpoint misconfiguration, resource exhaustion, data leakage. TLS and token configuration mitigate only some; collector auth, RBAC, limits, secret rotation, auditing, and load/security testing remain release gates.

## Validation
Local integration test passed on OpenJDK 21.0.13.1: compiled with available embedded compiler module using source/target 17, created an agent JAR, launched a real JVM, and received authenticated numeric telemetry via a loopback HTTP receiver. Invalid endpoint left the JVM running. Full `--release 17` API compatibility, Maven build, JDK 17/25 runtime matrix, overhead and security validation are not yet verified locally (full JDK tools and Maven are absent). No production readiness or performance claim is made.
