# Architecture and trust boundaries

The platform is pre-alpha. See [status](../STATUS.md) for exact verified capabilities and release gates. The original platform is independent; no Azul proprietary code, artwork, compiler internals, performance claims or proprietary UI are used.

```mermaid
flowchart LR
  JVM[Java workload] --> AGENT[Java agent / JMX samples]
  AGENT --> API[Authenticated v1 collector]
  API --> PG[(PostgreSQL / per-tenant records)]
  PG --> API
  API --> UI[Angular / local console]
  JVM --> DIAG[Local JFR/thread summaries]
  DIAG --> OPS[Operator review]
  JDK[Upstream OpenJDK source build] --> JVM
  BENCH[JMH / service / startup tests] --> JVM
  JVM --> LOCAL[Optional local inventory]
  LOCAL --> SBOM[Offline SBOM / OSV review]
```

## Boundaries and decisions
- **ADR-001, preserve upstream JVM:** use pinned upstream HotSpot sources and upstream notices/complete corresponding source. Keep platform Apache-2.0 code separate from GPL-2.0/ClassPath Exception derivatives and their applicable licenses. No new distribution branding before trademark clearance.
- **ADR-002, two collectors:** lightweight dependency-free loopback demo and Spring Boot/PostgreSQL enterprise collector. Both use the same strict v1 schema. The demo is not durable; database is authoritative for enterprise, server receive time determines retention. No distributed consensus claim.
- **ADR-003, explicit telemetry:** UUID per JVM launch, schemaVersion=1, timestampEpochMs, uptimeMs, heapUsedBytes, heapCommittedBytes, heapMaxBytes, liveThreads, gcCollections, gcCollectionTimeMs, processCpuTimeNs. All numeric values are integer; unsupported heap max/CPU may be -1. Server adds receivedAtEpochMs. POST /api/v1/metrics (ingest role); GET /api/v1/instances (read role, latest + ordered history). Reject unknown/duplicate keys, negative or inconsistent metrics and >4096 bytes. Bound 64 active JVMs per tenant, 60 samples per JVM, 15-minute freshness, global rate guard.
- **ADR-004, tenant authority:** static local mode uses distinct ingest/read credentials; OIDC mode validates signature, issuer, audience, expiry, explicit allowlisted tenant and scopes. Tenant comes exclusively from verified token, never request payload. Per-tenant DB queries/limits/audit. Direct TLS plus OIDC required for non-loopback, exact Host/Origin. No interactive login or automated credential renewal yet.
- **ADR-005, diagnostics privacy:** local capture explicitly authorized; JFR and thread dumps stay in temporary private storage, only numeric aggregates emitted. Inventory optional, archive fingerprints not class names. AI is optional and restricted to observations, never automatic production changes.
- **ADR-006, cloud qualification:** non-root image, restricted pod security, explicit Secret and network policy selectors. Kind smoke test is not real OpenShift/CNI qualification. Store all production secrets outside repository.
- **ADR-007, performance evidence:** synthetic JMH/service/launch tests with raw evidence, no parity claims. Production release requires repeated representative workloads, formal performance budget and rollback.

## Threat assumptions
Trusted operators, trusted OIDC issuer and configured JWKS HTTPS endpoints, trusted PostgreSQL service and its application role. Untrusted agent payloads and UI requests, stolen/expired tokens, cross-tenant identifier collisions, resource exhaustion, unsafe raw diagnostic output and artifact tampering are in scope. TLS confidentiality applies to collector transport; configure PostgreSQL TLS separately. Threats outside current verification include compromised issuer/DB/host, fine-grained principal audit, cross-node rate limits, browser extensions, CNI enforcement, key rotation, external penetration testing, immutable audit backup and real workload scale. Treat administrative hosts and secret stores as privileged.
