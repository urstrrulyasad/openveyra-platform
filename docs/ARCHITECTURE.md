# Proposed architecture (not implemented)

```mermaid
flowchart LR
  APP[Java workload] --> AGENT[Java agent: JMX / JFR]
  AGENT --> COL[Authenticated collector API]
  COL --> DB[(PostgreSQL)]
  DB --> API[Management API]
  API --> UI[Angular console]
  DB --> TUNE[Rules / optional local AI]
  COL --> SEC[Runtime inventory / CVE scanner]
  JDK[OpenJDK build pipeline] --> APP
  BENCH[Benchmark harness] --> APP
```

## Boundaries
- runtime: upstream HotSpot builds; isolated upstream source/patch provenance and required GPL/ClassPath notices.
- agent: in-process sampling, bounded queues, fail-open monitoring, redaction, Java 17-compatible initially.
- collector: Spring Boot telemetry ingestion; authenticated transport, batch validation, bounded workloads, errors and retry policy.
- console: Angular fleet monitoring, explicit recommendation approval, RBAC and audit; no proprietary UI clone.
- security: CycloneDX, runtime inventory and OSV matching; explain uncertainty instead of claiming exploitability.
- performance: JFR, GC, warm-up, AOT and reproducible JMH/service benchmarks.
- AI: optional local model with evidence-grounded recommendation layer, no production mutations by default.
- deployment: local demo then signed container images and restricted Kubernetes/OpenShift Helm deployment.

Decisions are provisional; record changes in ADRs. No measured results or compatibility claims until validated. No production banking data in this public repository.
