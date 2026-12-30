# OpenVeyra roadmap

OpenVeyra is a provisional brand for a free, self-hosted enterprise Java platform. No implementation or performance guarantees are implied by this roadmap.

## Release gates

| Release | Scope | Exit criteria |
|---|---|---|
| 0.1 Foundation | Build, agent, collector, reproducible demo | Clean CI; agent emits real metrics from sample app; reproducible run |
| 0.2 Observability | Fleet UI, persistence, profiling and alerts | Real telemetry, RBAC, audit trail, load and integration tests |
| 0.3 Security | SBOM, runtime inventory, CVE mapping | Validated matching with confidence levels, offline updates, security tests |
| 0.4 Performance | GC/JIT/AOT benchmarking and safe tuning | Reproducible baseline vs stock JDK; reversible recommendations |
| 0.5 Cloud & AI | Kubernetes/OpenShift, optional offline AI | Helm deployment, tenant isolation, verified recommendations, no automatic mutation by default |
| 1.0 Release candidate | Multi-platform distribution, maintenance and conformance | Signed releases, upstream security update SLA defined, support matrix, compatibility and threat-model review |
| Research | Experimental JVM/compiler and distributed compilation | Explicit experiments with measurable benefit and upstream licensing; no proprietary parity claim |

## Status tracking

[GitHub Issues](../../issues) are authoritative. Unassigned open issues are available for contribution; assigned issues are claimed. Use comments to report blockers, open a linked draft PR when work begins, and close only after acceptance criteria are verified. See CONTRIBUTING.md. Release gates are not calendar promises.

## Technical priorities

Start with Java 21/25 HotSpot and a Java 17-compatible agent; qualify 8/11 later only if feasible. Keep the collector/API in Java and UI in Angular. Use JFR, JMX, OpenTelemetry, PostgreSQL, OSV and reproducible benchmarks. Prefer upstream improvements over a hard fork. Modified OpenJDK sources retain applicable GPL-2.0/ClassPath Exception licensing; Apache-2.0 is for original platform code. Never use proprietary Azul internals or unlicensed data. No telemetry leaves the deployment by default.
