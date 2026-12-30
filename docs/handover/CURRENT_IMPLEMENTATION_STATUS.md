# OpenVeyra — Current Implementation Status

**Baseline Verified Commit:** `a357c89` (+ handover docs commit)  
**Authoritative Source:** `docs/planning/master_task_tracker.json` (generated dashboard: `docs/planning/MASTER_TASK_TRACKER.md`)

## 1. Tracker Summary (60 Atomic Tasks, 866.0 Person-Days)

| Status | Count | Notes |
|---|---|---|
| `VERIFIED` | **5** (`8.3%` task-count / `0.6%` effort-weighted) | `OV-ARCH-001`, `OV-OBS-002`, `OV-OPT-001`, `OV-STUDIO-001`, and baseline verified item |
| `IMPLEMENTED` | **37** (`70.0%` impl+ task-count / `67.0%` effort-weighted) | Code & unit tests exist; full integration/security/OS qualification pending |
| `NOT STARTED` | **12** | Native OpenJDK 21/Windows binaries, patched mgmt runtime, real MSI/Burn EXE/DEB, side-by-side VM test, full AppContainer escape suite, SSO/MFA/ABAC, deep tracing, jtreg/AQAvit |
| `BLOCKED` | **1** | `OV-ASSURE-001` (trademark clearance & external legal review) |
| `EXTERNAL VALIDATION REQUIRED` | **3** | `OV-AI-002` (live Ollama/cloud AI eval), `OV-RELEASE-002` (SLSA/Authenticode/HSM signing), `OV-ASSURE-002` (TCK/JCK & independent VAPT) |
| `RESEARCH REQUIRED` | **2** | `OV-RESEARCH-001` (shared JVMCI/compiler research), `OV-RESEARCH-002` (macOS/ARM64/RPM/PQC) |
| `RELEASE READY` | **0** (`0.0%`) | No production release artifacts built or certified |

> **Important:** Task-count completion is **NOT** production readiness. Release readiness is accurately **`0.0%`**.

## 2. Module-by-Module Implementation Reality

| Module | What IS Implemented & Tested | What IS NOT Done Yet |
|---|---|---|
| `agent/` (JDK 17+) | Baseline `TelemetryAgent` (`HttpClient`), passes upstream CI | No dedicated JUnit unit tests in `agent/src/test` |
| `agent-java8/` (JDK 8/11) | `--release 8`, `HttpURLConnection`, TLS 1.2+, v1 schema; `Java8TelemetryAgentTest` **3/3 PASS**; live-tested on `jdk1.8.0_191` | Not yet compiled/tested on JDK 11 |
| `collector/` | Dependency-free loopback MVP collector & static UI; upstream `VERIFIED` | No standalone JUnit tests inside `collector/src/test` |
| `security-core/` | `AuditLedger` (length-prefixed SHA-256 chain + truncation anchor), `SentinelEngine` (default-deny, persistent nonces, quarantine, revocation, delegation guard, 16-thread race test), `LocalVault` (AES-256-GCM, `v1:` envelopes, scopes, rotation, audit), `FileVaultStore` (atomic write, symlink reject, POSIX `0600` / Windows ACLs), **real Windows DPAPI `CurrentUser`** (`WindowsDpapiKeyProtector`), fail-closed `LinuxSecretServiceKeyProtector`, `AgentSandbox` (fail-closed `UNAVAILABLE` default), `UpdateVerifier` (Ed25519 + anti-rollback), `PersistentAntiRollbackStore`, `OfflineLicenseVerifier` (Community invariants always `true`), `RecoveryManager` (HMAC-SHA256 authenticated manifest + atomic restore). **14/14 JUnit PASS**. | Native Linux Secret Service / headless keyfile binding; HSM; working Windows AppContainer provisioning; Linux namespace/seccomp escape test suite |
| `shield-core/` | `ShieldEngine` (modes `DISABLED`/`MONITOR`/`ALERT`/`PROTECT`, JEP 290 `ObjectInputFilter`, JNDI/Process/SSRF/Path/Native/Crypto/SQLi/XSS/Attach/HeapDump/RateLimit), `ShieldRuntimeGuards`, `ShieldJdbcDriver` (`jdbc:openveyra:` dynamic proxy blocking SQLi **before** delegate execution), `ShieldAgent` (`-javaagent:` installing global JEP 290 filter, live-verified blocking `java.net.URI` and allowing `java.lang.String`). **13/13 JUnit PASS**. | Currently targets Java 17 (needs Java 8/11-compatible build/adapter); transparent zero-config bytecode instrumentation for Tomcat/Spring MVC/WebFlux/Netty/Kafka/arbitrary JDBC drivers; JMH overhead qualification (<2% observe, <5% protect) |
| `ai-gateway/` | `AiGateway`, `ProviderCatalog` (14 approved commercial/local providers), `HttpAiTransport` (SSRF/DNS/redirect/size/timeout/budget/Banking Mode guards). **4/4 JUnit PASS** (mock loopback HTTP). | Live provider qualification (Ollama/cloud); response-schema fuzzing & adversarial prompt-injection evaluation |
| `agent-flow/` | `AgentCatalog` (9 Community agents), `EnterpriseAgentCatalog` (15 Enterprise agents), `ExchangeRegistry` (Ed25519 signed packages, forbidden-capability check, revocation), `FlowEngine`. **4/4 JUnit PASS**. | Full end-to-end execution of real agent tools through sandboxed workers; visual Flow designer UI; distributed execution & enterprise maker-checker approvals |
| `cli/` | `OpenVeyraCli` (`--version`, `--help`, `status`, `studio`, `diagnose`, `scan`, `optimize`, `update`, `doctor`, `manage <recovery|license|jdk>`), `RuntimeIdentity` (real `app-jdk/bin/java[.exe]` probe, `INCOMPLETE_DEV_PACKAGE`), `JdkManager` (discover/active/use/pin/rollback/verifySha256), `SbomScanner` (CycloneDX 1.5, nested `BOOT-INF`/`WEB-INF`/`APP-INF`, explicit separation of SBOM inventory vs `--osv-db` matching). **6/6 JUnit PASS**. | `doctor` checks root classpath/filesystem for `web/console/index.html` instead of inspecting Spring Boot fat-JAR `BOOT-INF/classes/`; full offline OSV range matcher integration in CLI |
| `enterprise/` | Spring Boot 3.5.8, standalone embedded H2 (`db/migration-h2/`) + optional PostgreSQL 16 (`db/migration/`), `JdbcFleetStore` (`TransactionTemplate` around PG advisory lock), `TenantRateLimiter`, `ShieldHttpFilter` (Spring `OncePerRequestFilter`), `H2BackupService` (online `BACKUP TO` + HMAC snapshot + verified restore), `PlatformController` (`/overview`, `/jdks`, `/agents`, `/ai/providers`, `/sentinel`, `/shield`, `/license`, `/exchange`). **4/4 JUnit PASS**. Live `GET /console/index.html` returns HTTP **200**. | Full 23-section live CRUD UI wiring; PostgreSQL 16 re-test on Windows/CI; HTTP/CLI endpoint wiring for `H2BackupService`; AD/LDAP/SAML/MFA/ABAC; remote fleet actions |
| `console/` | Angular 20 Studio UI; `npm run test:unit` **3/3 PASS**, `ng build` **142.30 kB raw / 42.48 kB transfer** (3.609 s), staged into `enterprise/src/main/resources/web/console/` (zero Node.js at runtime). `console/package-lock.json` verified & committed. | `npm audit --omit=dev`: **4 high** in `@angular/*@20.3.0` (upgrade pending); Playwright E2E/axe tests not re-run locally; 2 NG8107 warnings in `console/src/main.ts:49`; visual Flow designer & full interactive tabs |
| `benchmark/` | JMH `PaymentBenchmark` compiles & shades cleanly | Multi-workload banking suite & dedicated-host regression baselines pending |
| `build/` & `packaging/` | Centralized `jdk-versions.yaml` with **5 verified OpenJDK GA tags/SHAs**; `build.ps1` / `build.sh` with strict `bundle \| app-image \| msi \| exe` separation; `packaging/windows/{openveyra.wxs,build-windows.ps1}`; `packaging/linux/build-deb.sh`; `packaging/sandbox/{linux-isolate.sh,windows-isolate.ps1}` | No compiled OpenVeyra OpenJDK binaries yet; no real `.msi`/Burn `.exe`/`.deb` installers generated yet; no side-by-side VM lifecycle test |

## 3. Verified JDK Source Pins (`build/config/jdk-versions.yaml`)

All 5 passed `scripts/validate_build_registry.py --jdk-version <v> --require-pinned` (exit `0`):

| Major | Repository | GA Tag | Peeled Commit SHA | Port | UpgradeCode |
|---|---|---|---|---|---|
| 8 | `openjdk/jdk8u` | `jdk8u514-ga` | `4a152652d752aa0221cc5a5c3438a51a5160e870` | `18088` | `D4B2C9A0-5A18-4F6D-9B72-3C8C4E120008` |
| 11 | `openjdk/jdk11u` | `jdk-11.0.33.1-ga` | `8404542c8c9d0df7eedb7e511f2a02c17585a8b2` | `18011` | `D4B2C9A0-5A18-4F6D-9B72-3C8C4E120011` |
| 17 | `openjdk/jdk17u` | `jdk-17.0.21.1-ga` | `10ebaa9a96d18973cfd08ec6828965886945f14f` | `18017` | `D4B2C9A0-5A18-4F6D-9B72-3C8C4E120017` |
| 21 *(default)* | `openjdk/jdk21u` | `jdk-21.0.13.1-ga` | `7a7090bd432d6e8b4e6106593957513a84e7add4` | `18021` | `D4B2C9A0-5A18-4F6D-9B72-3C8C4E120021` |
| 25 | `openjdk/jdk25u` | `jdk-25.0.5.1-ga` | `d748fac9683a445a8d76c40f132a83604df82efb` | `18025` | `D4B2C9A0-5A18-4F6D-9B72-3C8C4E120025` |

> **Note:** Source pinning does **NOT** mean native OpenJDK compilation is complete.

## 4. Local Dev Artifact Locations (Gitignored `target/`)

- `target/mgmt-runtime/` — trimmed `jlink` private runtime built from local **Oracle JDK 17.0.1** (**DEV-FIXTURE-NOT-FOR-RELEASE**).
- `target/dist/jdk21/app-image/OpenVeyra-jdk21-dev-launcher/` — `jpackage` development launcher (**NOT an installer**), explicitly reports `INCOMPLETE_DEV_PACKAGE` because no `-AppJdkHome` was supplied.
- `target/dist/jdk21/app-image/OpenVeyra-jdk21-dev-launcher-0.1.0-windows-x64.zip` (`sha256=b4e888c094c0ad7b7c2cbb34ce7bdd79ae166bd0dc6f929be9d12235dd10a151`).
- `enterprise/target/openveyra-enterprise-0.1.0-SNAPSHOT.jar` — includes embedded Angular 20 Studio under `BOOT-INF/classes/web/console/`.
