# AGENTS.md — OpenVeyra Platform Coding Agent Guide

This repository (`https://github.com/urstrrulyasad/openveyra-platform.git`) is **OpenVeyra**, a secure, AI-native, open-core enterprise Java platform.

## 1. Product Definition & Scope Boundaries

- **Positioning:** *Run Java. Protect applications. Optimize performance. Automate operations.*
- **Model:** Single common codebase, build-time JDK selection (`build.ps1 -JdkVersion <v>` / `build.sh --jdk-version <v>`), side-by-side JDK-specific installers.
- **Editions:** Open Core (`Community` free commercial Java + essential security + Sentinel + BYOAI + local agents + Banking Mode; `Enterprise` centralized governance, fleet HA, maker-checker, 15 enterprise agents, signed offline license).
- **Explicit NON-goals (do not expand scope):** Not an OS firewall, kernel packet filter, endpoint antivirus, or volumetric DDoS appliance. Strictly JDK, JVM, and supported Java application execution environments.
- **Zero mandatory external dependencies:** Do NOT make Docker, Kubernetes, Helm, PostgreSQL, Python, Node.js, cloud services, or AI providers mandatory for standalone installation or ordinary Java execution. Default DB is pure-Java embedded **H2** (`db/migration-h2/`); **PostgreSQL 16** (`db/migration/`) is optional Enterprise HA.

## 2. Three Distinct JDK Roles (Never Conflate)

1. **Boot JDK:** Compiles OpenJDK from upstream source (e.g., JDK 20/21 to compile JDK 21).
2. **Application JDK:** Selected at build time (`8`, `11`, `17`, `21`, `25`), physically bundled in `app-jdk/` for customer applications. Verified by probing `app-jdk/bin/java[.exe]` via `RuntimeIdentity`.
3. **Private Management Runtime:** Trimmed `jlink` JDK 17+ runtime for OpenVeyra management services only; NEVER overrides customer `JAVA_HOME`.

## 3. Repository Layout (11 Maven Modules + Angular Console)

| Path | Responsibility | Target JDK |
|---|---|---|
| `agent/` | Java 17+ `TelemetryAgent` (`HttpClient`) | 17+ |
| `agent-java8/` | Java 8/11-compatible `TelemetryAgent` (`HttpURLConnection`, TLS 1.2+) | 8/11 (`--release 8`) |
| `collector/` | Dependency-free loopback HTTP collector & MVP dashboard | 17+ |
| `security-core/` | `AuditLedger`, `SentinelEngine`, `LocalVault`, `FileVaultStore`, `KeyProtector` (PBKDF2 + real Windows DPAPI + fail-closed Linux Secret Service), `AgentSandbox`, `UpdateVerifier`, `PersistentAntiRollbackStore`, `OfflineLicenseVerifier`, `RecoveryManager` | 17+ |
| `shield-core/` | `ShieldEngine`, `ShieldRuntimeGuards`, `ShieldJdbcDriver` (`jdbc:openveyra:` proxy), `ShieldAgent` (`-javaagent:` JEP 290 global `ObjectInputFilter`) | 17+ |
| `ai-gateway/` | `AiGateway`, `ProviderCatalog` (14 providers), `HttpAiTransport` (SSRF/DNS/redirect/budget guards) | 17+ |
| `agent-flow/` | `AgentCatalog` (9 Community), `EnterpriseAgentCatalog` (15 Enterprise), `ExchangeRegistry`, `FlowEngine` | 17+ |
| `cli/` | Optional minimal `openveyra` CLI (`OpenVeyraCli`, `RuntimeIdentity`, `JdkManager`, `SbomScanner`) | 17+ |
| `enterprise/` | Spring Boot 3.5.8 API, embedded H2 + optional PostgreSQL 16 `FleetStore`, `TenantRateLimiter`, `ShieldHttpFilter`, `H2BackupService`, `PlatformController` | 17+ |
| `benchmark/` | JMH `PaymentBenchmark` | 17+ |
| `console/` | Angular 20 Studio UI (built into `enterprise/src/main/resources/web/console/`) | Node 22 build-time only |
| `build/config/` | Centralized `jdk-versions.yaml`, `platform-matrix.yaml`, `capability-matrix.yaml` | — |
| `packaging/` | `windows/` (WiX), `linux/` (DEB), `sandbox/` (`linux-isolate.sh`, `windows-isolate.ps1`) | — |
| `docs/planning/` | Authoritative `master_task_tracker.json` (60 tasks) + schema + generated `MASTER_TASK_TRACKER.md` | — |
| `docs/handover/` | Complete handover documentation | — |

## 4. Non-Negotiable Security & Licensing Invariants

- **No LLM in the synchronous Java request path.** AI is strictly asynchronous/advisory.
- **Zero-trust AI:** Treat every AI model, provider, agent, skill, plugin, and MCP server as potentially malicious. Every privileged tool call must pass `SentinelEngine`.
- **Fail-closed:** If OS isolation is unavailable, disable untrusted agent execution (`AgentSandbox`). Never use deprecated Java Security Manager as a primary sandbox.
- **No silent installer fallback:** `-Format exe` and `-Format msi` in `build.ps1` MUST fail if WiX is absent. Never substitute `app-image` for an installer.
- **No fake runtime reporting:** `RuntimeIdentity` must probe the real `app-jdk/bin/java[.exe]` binary. Missing `app-jdk` MUST report `INCOMPLETE_DEV_PACKAGE`.
- **License & expiry invariants:** License expiration or tampering must NEVER stop standard Java execution, NEVER disable essential security controls, and NEVER delete audit evidence (`standardJvmAllowed`, `essentialSecurityAllowed`, `auditReadAllowed` always `true`).
- **Banking Mode (Community):** Air-gapped default, external AI disabled unless explicitly approved, zero mandatory external telemetry, deterministic enforcement.
- **Licensing separation:** Preserve GPLv2+CPE for OpenJDK components, Apache-2.0 for independent Community modules, and clean boundaries for Enterprise extensions.

## 5. Build & Verification Commands

```bash
# Full Java/Maven build & unit tests (11 modules)
mvn -B clean verify

# Angular Studio tests & production build (stages zero-Node static bundle)
cd console && npm ci && npm run test:unit && npm run build
# Then copy console/dist/browser/* -> enterprise/src/main/resources/web/console/

# Validate centralized JDK registry (all 5 LTS GA pins)
python3 scripts/validate_build_registry.py --jdk-version 21 --require-pinned

# Validate authoritative 60-task tracker & regenerate MASTER_TASK_TRACKER.md
python3 scripts/validate_tracker.py

# Parameterized builds (distinguishes bundle | app-image | msi | exe / deb)
.\build.ps1 -JdkVersion 21 -Mode dev -Format app-image [-AppJdkHome <path>]
./build.sh --jdk-version 21 --mode dev --format deb
```

## 6. Mandatory Contribution & Verification Gates

1. Use focused feature branches off `main`; never force-push `main`.
2. Never commit secrets, private keys, tokens, local filesystem paths, `.pyc`, `node_modules/`, `dist/`, or generated binaries/JARs.
3. Never claim a feature, compiled OpenJDK binary, installer, certification, or security test is complete/verified without reproducible execution evidence.
4. Distinguish clearly between: (a) source pins, (b) compiled binaries, (c) dev `app-image` launchers, (d) real Windows MSI/EXE & Linux DEB installers, (e) unit tests, (f) integration/escape tests, and (g) external legal/TCK/signing/VAPT gates.
5. Update `docs/planning/master_task_tracker.json` and re-run `scripts/validate_tracker.py` whenever task status or evidence changes.
6. Run `mvn -B clean verify` before merging any Java change.
