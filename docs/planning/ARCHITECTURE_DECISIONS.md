# OpenVeyra — Architecture Decision Records (ADRs)

## ADR-001: Modular Monolith Control Plane + Isolated Agent Sandboxes
- **Status:** Accepted (2026-12-30)
- **Decision:** Keep the 16 logical product modules inside a cohesive `openveyra-core` JVM control plane + dual versioned runtime agents (`agent-java8`, `agent-java17`) + strictly out-of-process sandboxes (OS process / Wasm) for untrusted AI/custom agents.
- **Rationale:** Avoids 16-microservice deployment bloat, enables single EXE/DEB standalone installation, and keeps Sentinel isolated from untrusted code.

## ADR-002: Embedded Pure-Java H2 as Default Standalone Database
- **Status:** Accepted (2026-12-30)
- **Decision:** Use embedded H2 (pure Java, file-backed, zero native dependencies) as the default standalone store behind a clean `FleetStore` persistence abstraction. Keep PostgreSQL 16 as an optional Enterprise HA backend.
- **Caveat:** Do not assume H2 PostgreSQL compatibility mode provides 100% SQL parity. Maintain explicit H2 vs. PostgreSQL Flyway migrations and run tests against both engines.

## ADR-003: Windows WiX v4 MSI + EXE Bootstrapper & Linux DEB
- **Status:** Accepted (2026-12-30)
- **Decision:** Target WiX Toolset v4 for enterprise Windows MSI (GPO/SCCM/Intune silent install, repair, upgrade, rollback, uninstall) plus a user-friendly EXE bootstrapper; native DEB packages with optional hardened systemd services on Debian/Ubuntu. Preserve Docker/Helm strictly as optional enterprise targets.
- **Caveat:** Verify exact `jpackage` + WiX v4 compatibility on a Windows packaging runner before locking the final CI pipeline.

## ADR-004: Dual-Target Agents (`agent-java8` and `agent-java17+`)
- **Status:** Accepted (2026-12-30)
- **Decision:** Keep `agent/` targeting Java 17+ (`java.net.http.HttpClient`) and add `agent-java8/` targeting Java 8 bytecode (`HttpURLConnection`, TLS 1.2+ enforced) for JDK 8 and 11 targets. Both emit the identical v1 telemetry schema.
- **Security note:** Local JDK `8u191` is used strictly for legacy compatibility testing — never distributed as a recommended production runtime.

## ADR-005: Independent OpenJDK Builds (LTS 8, 11, 17, 21, 25; Default 21)
- **Status:** Accepted (2026-12-30)
- **Decision:** Compile OpenJDK independently from pinned upstream source revisions using minimal version-specific patch queues. Java 21 is the initial default runtime. Qualify with `jtreg` and AQAvit; track official TCK/JCK and `"OpenVeyra"` trademark clearance externally.

## ADR-006: Zero-Trust AI & Deterministic Sentinel Boundary
- **Status:** Accepted (2026-12-30)
- **Decision:** Treat every AI model, provider, agent, skill, plugin, MCP server, and workflow as untrusted. Never place an LLM in the synchronous Java request path. Enforce default-deny capability tokens, strict schemas, Ed25519 signed updates/policies, tamper-evident hash-chained audit logs, AES-256-GCM Vault brokering, and an emergency AI kill switch in `security-core` (Community Edition).

## ADR-007: Licensing & Edition Boundaries
- **Status:** Accepted (2026-12-30 — pending external legal review)
- **Decision:** GPLv2+CPE for OpenJDK components, Apache-2.0 for independent Community modules, and signed legally independent Enterprise extensions. Process separation alone is not assumed to guarantee licensing compliance — obtain formal legal review before commercial distribution. License expiry never stops JVMs or disables essential security controls.
