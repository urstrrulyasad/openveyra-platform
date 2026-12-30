# OpenVeyra — Pending Development & Execution Roadmap

This file orders the remaining work in strict dependency order so the next coding agent (ChatGPT/Codex) can execute immediately without rediscovering blockers.

## 1. Immediate First Action (Push & Run CI)

1. Push `main` to `origin` (`https://github.com/urstrrulyasad/openveyra-platform.git`) with authorized GitHub credentials (never force-push).
2. Trigger and fix any CI failures in:
   - `openjdk-source.yml` (Linux amd64 OpenJDK compilation)
   - `installers-and-jdk.yml` (parameterized JDK + WiX MSI + Linux DEB matrix)
   - Existing regression workflows (`agent-ci.yml`, `angular-console.yml`, `migration-retention.yml`, `oidc-tls.yml`, `runtime-security-ai.yml`, `deployment.yml`, `performance-experiments.yml`)
3. Record actual remote commit SHAs and CI run URLs inside `docs/planning/master_task_tracker.json`.

## 2. Priority 1 — Actual OpenJDK Binaries & Management Runtime

| Task | Description | Dependencies | Execution Environment |
|---|---|---|---|
| `OV-JDK-007` | Native Linux amd64 compiled OpenVeyra JDK 21 binary + branding + checksums + SBOM + provenance + `jtreg`/AQAvit | `OV-JDK-006` | GitHub Actions `ubuntu-latest` / Linux amd64 |
| `OV-JDK-008` | Native Windows x64 compiled OpenVeyra JDK 21 binary + branding + checksums + SBOM + provenance + `jtreg`/AQAvit | `OV-JDK-006` | `windows-2022` (VS Build Tools + Cygwin/MSYS2 + boot JDK 20/21) |
| `OV-JDK-001` / `OV-JDK-002` / `OV-JDK-003` | Extend native builds to JDK 8, 11, 17, and 25 on both Linux amd64 and Windows x64 | `OV-JDK-007`, `OV-JDK-008` | CI matrix |
| `OV-JDK-010` | Replace local Oracle JDK 17.0.1 dev runtime with current security-patched, properly licensed OpenVeyra/OpenJDK `jlink` private management runtime | `OV-JDK-007`, `OV-JDK-008` | Both OS |
| `OV-JDK-005` | Automated upstream OpenJDK tag/SHA drift detector & patch-sync PR generator | `OV-JDK-006` | GitHub Actions scheduled |

## 3. Priority 2 — Real Offline Installers & Side-by-Side Qualification

| Task | Description | Dependencies |
|---|---|---|
| `OV-INSTALL-002` | Real Windows WiX MSI (`OpenVeyra-<ver>-jdk<major>-windows-x64.msi`) bundling physical `app-jdk/` + `mgmt-runtime/` + Studio + platform + services + shortcuts | `OV-JDK-008`, `OV-JDK-010` |
| `OV-INSTALL-006` | Real offline Windows EXE bootstrapper (WiX Burn) | `OV-INSTALL-002`, `OV-INSTALL-005` |
| `OV-INSTALL-003` | Real standalone Debian/Ubuntu amd64 `.deb` packages (`openveyra-8..25`) with optional systemd units, upgrade, remove, purge | `OV-JDK-007`, `OV-JDK-010` |
| `OV-INSTALL-007` | Side-by-side VM qualification: JDK 8 + 17 + 21 installed concurrently; independent upgrade & uninstall | `OV-INSTALL-002`, `OV-INSTALL-003` |
| `OV-INSTALL-008` | Add Windows/Linux desktop shortcuts to Studio + fix `openveyra doctor` to inspect `BOOT-INF/classes/web/console/index.html` inside `openveyra-enterprise.jar` | `OV-INSTALL-002`, `OV-INSTALL-003` |

## 4. Priority 3 — Security, Isolation, Vault & Transparent Shield

| Task | Description | Dependencies |
|---|---|---|
| `OV-SENTINEL-003` | Working Windows AppContainer / restricted-token provisioning + Linux namespace/seccomp escape test suite (proving BOTH permitted and prohibited FS/network/credential/child-process attempts) | `OV-SENTINEL-002` |
| `OV-VAULT-001` | Real Linux Secret Service (`libsecret`/D-Bus) + secure headless encrypted keyfile; HSM SPI; backup/recovery integration | `OV-VAULT-002` |
| `OV-SHIELD-004` | Java 8/11-compatible Shield module (`--release 8`, fallback where JEP 290 differs); transparent zero-config bytecode/framework adapters for Spring Boot, Spring MVC, WebFlux, Tomcat, Netty, JDBC drivers, Kafka; JMH overhead (<2% observe, <5% protect) | `OV-SHIELD-003` |
| `OV-RECOVERY-002` | Wire `H2BackupService` to CLI (`manage recovery`) & authenticated admin API + crash-termination recovery test | `OV-RECOVERY-001` |
| `OV-UPDATE-001` | Evaluate TUF metadata format; add root key rotation/revocation compromise drill & interrupted-update rollback test | — |

## 5. Priority 4 — Full Functional Modules & Enterprise/Banking

- `OV-CLI-001`: Replace simple substring OSV matching in `OpenVeyraCli.scan` with full SemVer/Maven range matching + external running Spring Boot PID `jcmd` test.
- `OV-OBS-003`: HTTP/API latency, JDBC ops, connection pools, Kafka, exception counts, OpenTelemetry/Prometheus integration.
- `OV-AGENT-001` / `OV-ENT-001` / `OV-FLOW-001`: Connect all 24 agents to executable read-only tools through Sentinel; build interactive visual Flow designer; add persistent workflow state, pause/resume/compensation, idempotency, maker-checker approval binding.
- `OV-STUDIO-002`: Wire remaining Studio tabs to live CRUD/action APIs, fix NG8107 warnings in `console/src/main.ts`, re-run Playwright E2E + axe-core accessibility suite.
- `OV-GOV-002`: AD/LDAP/SAML, interactive SSO, MFA, ABAC, JIT access, segregation of duties, maker-checker enforcement.
- `OV-FLEET-001`: HA controller actions, remote discovery/tuning/upgrade with signed commands.
- `OV-BANK-001`: Banking Adoption Kit & air-gapped end-to-end acceptance test.
- `OV-QA-001`: `jtreg`, AQAvit, 20-framework matrix, fuzzing, adversarial AI/MCP/prompt-injection suite, 168-hour bare-metal soak.

## 6. External / Non-Code Blockers (Track Separately; Never Fabricate)

| Task | Blocker |
|---|---|
| `OV-ASSURE-001` | Trademark clearance for "OpenVeyra" & external legal opinion on GPLv2+CPE vs Apache-2.0 vs commercial Enterprise extensions |
| `OV-ASSURE-002` | Official Oracle/Eclipse TCK/JCK access & qualification + independent third-party VAPT + contractual support/patch SLAs |
| `OV-RELEASE-002` | Production Authenticode / GPG / HSM signing keys & SLSA L3 build provenance infrastructure |
| `OV-AI-002` | Real local Ollama/llama.cpp & live cloud AI provider accuracy, hallucination, and adversarial prompt-injection evaluation |
| `OV-RESEARCH-001` / `OV-RESEARCH-002` | Long-term JVM/GC/JIT/compiler R&D; macOS, ARM64, RPM, PQC |
