# OpenVeyra — Known Issues & Environment Caveats

All known issues are listed truthfully as of `a357c89` (+ handover commit).

## 1. Product / Code Gaps

1. **No independently compiled OpenVeyra OpenJDK binaries exist yet.** All 5 LTS GA tags/SHAs are pinned and validated in `build/config/jdk-versions.yaml`, but no native Windows or Linux OpenJDK build artifact has been produced or `jtreg`/AQAvit-qualified.
2. **Local dev runtime is Oracle JDK 17.0.1.** The trimmed `target/mgmt-runtime/` created by `jlink` uses the developer host's outdated Oracle JDK 17.0.1 (`DEV-FIXTURE-NOT-FOR-RELEASE`). Must NOT be distributed in any production artifact.
3. **No real Windows `.msi` / Burn `.exe` or Linux `.deb` installers exist yet.** The local `OpenVeyra-jdk21-dev-launcher` is a `jpackage --type app-image` launcher only, explicitly labeled `INCOMPLETE_DEV_PACKAGE` when `-AppJdkHome` is absent.
4. **`openveyra doctor` reports `studioBundled: false` inside fat-JAR distributions.** `OpenVeyraCli.handleDoctor` checks `web/console/index.html` on the filesystem and root classpath; the Angular 20 Studio bundle actually lives at `BOOT-INF/classes/web/console/index.html` inside `openveyra-enterprise-0.1.0-SNAPSHOT.jar`. Update `handleDoctor` to inspect the nested Spring Boot JAR path.
5. **`shield-core` compiles with Java 17 release.** It is NOT yet usable on Java 8 or Java 11 applications. A dedicated Java 8/11-compatible Shield artifact is required.
6. **Transparent Shield coverage is partial.** `ShieldJdbcDriver` requires `jdbc:openveyra:<url>` (or manual `wrap()`), and `ShieldHttpFilter` runs inside OpenVeyra's own Spring Boot management app — they do NOT automatically protect arbitrary unmodified third-party Java applications without bytecode/container instrumentation adapters.
7. **Simple OSV matching in `openveyra scan --osv-db`.** Uses exact `bomRef` key lookup in a flat JSON file rather than full SemVer/Maven range matching + VEX export. Without `--osv-db`, `scan` is strictly SBOM inventory.
8. **Missing native Sentinel AppContainer & Linux seccomp execution tests.** Both `packaging/sandbox/windows-isolate.ps1` and `packaging/sandbox/linux-isolate.sh` exist; `windows-isolate.ps1` fails closed (note: `Write-Error` with `ErrorActionPreference=Stop` exits `1` rather than explicit `126`) until verified AppContainer/restricted-token provisioning is implemented.
9. **Linux Secret Service & HSM Vault adapters are fail-closed stubs.** Only PBKDF2 passphrase and Windows DPAPI `CurrentUser` are concretely implemented and tested.
10. **Angular compiler warnings (non-fatal):** Two `NG8107` unnecessary optional-chaining warnings in `console/src/main.ts:49` during `ng build`.
11. **`agent/` and `collector/` lack dedicated JUnit test classes** under `src/test/java` (covered by integration/CI scripts instead).
12. **Resolved in dependency update (local evidence):** Angular framework, compiler and build tooling are pinned to 20.3.36. The regenerated lockfile resolves exclusively to registry.npmjs.org with integrity fields. `npm audit --omit=dev --audit-level=high` reported zero advisories on 2026-12-30; the Angular acceptance workflow now gates high/critical production advisories. Development-tool dependencies and future advisories remain subject to ongoing review.
13. **24 agents / 14 AI providers are cataloged with interfaces/guards, not live end-to-end tool/model qualification.** `ai-gateway` tests use mock loopback HTTP servers only.
14. **`H2BackupService` is tested via JUnit** (`H2BackupServiceTest`) but not yet wired to a CLI/HTTP management endpoint.

## 2. Local Windows Host Test Caveats (Pre-Existing / Environmental)

- **`tests/test_runtime_capture.py::test_live_capture`** fails locally on Windows at `jcmd JFR.start` (`Diagnostic command failed or exceeded output limit`); passes on Linux CI.
- **`tests/test_advisory_workflow.py::test_real_loaded_inventory`** fails when `target/local/agent.jar` has not been built via POSIX `scripts/build-local.sh` (`test_cache` and `test_reviews_expire` pass).
- **`winget install WiXToolset.WiXToolset`** fails locally without administrator privileges and `NetFx3`.
- **GitHub push** could not authenticate non-interactively in this environment (SSH `Permission denied (publickey)`; no HTTPS credential cached).
- **Local Python path:** `python` on PATH may resolve to the Windows Store stub unless Python 3.13 is placed ahead on PATH (handled automatically by `build.ps1`).

