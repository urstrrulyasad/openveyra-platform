# OpenVeyra Architecture (Current Baseline + Approved Decisions)

See [ARCHITECTURE_DECISIONS.md](planning/ARCHITECTURE_DECISIONS.md) and [MASTER_TASK_TRACKER.md](planning/MASTER_TASK_TRACKER.md) for the authoritative tracker and ADRs.

- Default standalone persistence: pure-Java embedded **H2** (`FleetStore` abstraction in `enterprise/`); **PostgreSQL 16** remains optional for Enterprise HA.
- Dual-target agents: `agent-java8` (JDK 8/11) and `agent` (JDK 17+).
- Zero-trust security boundary: `security-core` (`SentinelEngine`, `AuditLedger`, `LocalVault`, `UpdateVerifier`).
- Pure-Java CLI: `cli` (`JdkManager`, nested `SbomScanner`).
- Packaging: `packaging/windows` (WiX v4 MSI/EXE) and `packaging/linux` (DEB + hardened systemd). `deploy/` (Docker/Helm) is optional.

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
