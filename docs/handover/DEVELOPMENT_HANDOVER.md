# OpenVeyra — Development Handover

**Handover Date:** 2026-12-30  
**Repository:** `https://github.com/urstrrulyasad/openveyra-platform.git`  
**Base Verified Commit (prior to handover doc commit):** `a357c89` (`Merge honest packaging, RuntimeIdentity, DPAPI, H2 online backup, embedded Studio, and 60-task tracker`)  
**Remote Baseline (`origin/main`):** `921481b` (`Verify database upgrade and retention (#31)`)  
**Tracker Version:** `docs/planning/master_task_tracker.json` (schema v2.0, **60 atomic tasks**, **866.0 person-days**)

## 1. Purpose of This Handover

Remaining development is transitioning to **ChatGPT/Codex**. This document package provides complete, honest, evidence-backed orientation without overclaiming any incomplete or externally gated feature.

Read these companion documents in order:

1. [`AGENTS.md`](../../AGENTS.md) — rules, architecture invariants, commands, verification gates
2. [`CURRENT_IMPLEMENTATION_STATUS.md`](CURRENT_IMPLEMENTATION_STATUS.md) — exact module-by-module status & verified evidence
3. [`PENDING_DEVELOPMENT.md`](PENDING_DEVELOPMENT.md) — prioritized backlog, task dependencies, execution order, external blockers
4. [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) — honest defects, gaps, and local-environment caveats
5. [`BUILD_AND_TEST_GUIDE.md`](BUILD_AND_TEST_GUIDE.md) — exact build, JDK pin, packaging, and test commands
6. [`SECURITY_LIMITATIONS.md`](SECURITY_LIMITATIONS.md) — exact security boundaries, non-goals, and unverified gates

## 2. Approved Core Product Requirements

- **Product:** OpenVeyra — Secure, AI-Native, Open-Core Enterprise Java Platform.
- **Core Modules (16 logical boundaries, modular monolith + minimal agents, NOT 16 microservices):** Runtime, Shield, Sentinel, Optimize, Observe, Intelligence, Agents (9 Community + 15 Enterprise), Flow, Studio, Fleet, Vault, Governance, Exchange, Assurance, Recovery, Secure Update.
- **Initial OS Targets:** Windows x64 (`.exe` Burn bootstrapper + `.msi`) and Debian/Ubuntu Linux amd64 (`.deb`). Future: macOS, Linux/Windows ARM64, RPM.
- **JDK Strategy:** Independently compiled OpenJDK **8, 11, 17, 21 (default), 25** from pinned upstream GA revisions. One common codebase; build-time JDK selection (`build.ps1 -JdkVersion <v>` / `build.sh --jdk-version <v>`).
- **Standalone / Offline-First:** No mandatory Docker, Kubernetes, Helm, PostgreSQL, Python, Node.js, cloud, internet, or external AI.
- **Editions:**
  - **Community (free commercial Java):** Independent JDK distribution, essential Shield & Sentinel, Banking Mode, BYOAI, offline AI, 9 local agents, Custom Agent SDK, local Flow, Studio, Vault, Recovery, minimal optional CLI, CycloneDX SBOM.
  - **Enterprise (signed offline license):** 15 Enterprise agents, centralized Fleet HA (optional PostgreSQL 16), maker-checker, AD/LDAP/SAML/SSO/MFA/ABAC, enterprise governance & centralized audit, contractual SLAs.
  - **Non-negotiable expiry invariant:** License expiry/tampering NEVER interrupts standard Java execution, disables essential security, or deletes audit records.

## 3. Approved Key Architecture Decisions (See `docs/planning/ARCHITECTURE_DECISIONS.md`)

- **Default DB:** Pure-Java embedded H2 (`enterprise/src/main/resources/db/migration-h2/`); optional PostgreSQL 16 HA (`db/migration/`) with explicit separate migrations.
- **Dual-Target Telemetry Agents:** `agent-java8` (`--release 8`, `HttpURLConnection`) for JDK 8/11; `agent` (`HttpClient`) for JDK 17+.
- **Side-by-Side Safety:** Unique `UpgradeCode` GUIDs, unique default service ports (`18088`, `18011`, `18017`, `18021`, `18025`), unique DEB package names (`openveyra-8`, `openveyra-11`, `openveyra-17`, `openveyra-21`, `openveyra-25`).
- **Packaging Format Honesty:** Explicit separation between `bundle`, `app-image` (dev launcher only), `msi`, and `exe`/`deb`. Zero silent fallback from installer to `app-image`.
- **Runtime Identity Truthfulness:** `RuntimeIdentity` probes actual `app-jdk/bin/java[.exe]`. Missing `app-jdk` reports `INCOMPLETE_DEV_PACKAGE`. A present launcher refused before execution reports `UNKNOWN` / `APP_JDK_PROBE_FAILED`, as does an unsuccessful version probe. An app-home alias is accepted only if its real home is strictly inside the installation. From that home, `bin/java[.exe]` must be a direct, regular, nonempty executable, without redirected components. Only explicit `buildMode=dev` fixtures pointing at the running VM’s exact `java.home` may report that VM’s identity without probing; this does not make an external JDK bundled or qualify the package.
- **Zero-Trust AI & Deterministic Security:** No LLM in synchronous request path; default-deny Sentinel; AI providers untrusted; Banking Mode blocks external AI by default.

## 4. Commit Chain Added Above `origin/main` (`921481b`)

| Commit | Summary |
|---|---|
| `9419b1f` | Foundation: tracker schema/validator, `agent-java8`, `security-core`, `cli`, H2 `FleetStore`, packaging skeletons, review fixes (PG tx lock, length-prefixed hashes, replay/quarantine, Vault v1/rotation) |
| `bcd0904` | `shield-core`, `ai-gateway`, `AgentSandbox`, `OfflineLicenseVerifier`, `RecoveryManager`, `.gitignore` hygiene |
| `5b149da` | `ShieldRuntimeGuards`, `ProviderCatalog` (14 providers), `HttpAiTransport`, `agent-flow`, HMAC `RecoveryManager`, `PersistentAntiRollbackStore`, CI workflows |
| `d91fa82` | `PlatformController`, Studio tabs, 15 Enterprise agents, `ExchangeRegistry`, `KeyProtector` SPI, 16-thread nonce concurrency test |
| `f1c5c52` | Parameterized JDK build system (`build.ps1`/`build.sh`), `build/config/*.yaml`, side-by-side WiX/DEB, minimal `openveyra` CLI |
| `693646d` | Verified official upstream OpenJDK 8/11/17/21/25 GA tags & peeled commit SHAs |
| `2d752a7` | `ShieldJdbcDriver`, `ShieldAgent` (`-javaagent:`), `ShieldHttpFilter`, OS sandbox scripts, `FileVaultStore`, CLI recovery/license |
| `a357c89` | Format separation (`app-image` vs `exe`/`msi`), `RuntimeIdentity`, live MXBean/jcmd CLI ops, OSV-separated scan, real Windows DPAPI, online H2 `BACKUP TO`, embedded Angular Studio, 60-task tracker |
| *(handover commit)* | `console/package-lock.json`, `AGENTS.md`, `docs/handover/*` |

## 5. GitHub Push / CI Status

- Local repository remote: `https://github.com/urstrrulyasad/openveyra-platform.git`.
- SSH (`git@github.com`) returned `Permission denied (publickey)` in this environment; HTTPS push requires user authentication (`gh auth login` or configured credential helper / PAT outside chat).
- Check the final handover summary message for whether push succeeded or remained pending authentication.
- GitHub Actions workflows ready to run upon push:
  - `openjdk-source.yml` — Linux OpenJDK source build
  - `installers-and-jdk.yml` — matrix JDK/MSI/DEB build workflow
  - `agent-ci.yml`, `angular-console.yml`, `deployment.yml`, `migration-retention.yml`, `oidc-tls.yml`, `performance-experiments.yml`, `runtime-security-ai.yml`
- **No CI runs have executed yet for commits above `921481b`.**
