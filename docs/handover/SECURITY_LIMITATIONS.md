# OpenVeyra — Security Limitations & Honest Boundaries

Do **NOT** claim security properties beyond what is listed and verified below.

## 1. Fundamental Scope Limitations (By Design)

- OpenVeyra cybersecurity is strictly scoped to the **JDK, JVM, and supported Java application execution environments**.
- OpenVeyra is **NOT** an operating system firewall, kernel packet filter, endpoint antivirus, or volumetric DDoS protection appliance.
- Java-layer controls **cannot** stop:
  - Malicious native/JNI code running inside the JVM process
  - Compromised operating system administrators / root users
  - Hardware/microarchitectural attacks or compromised host OS kernels

## 2. Current Control-by-Control Enforcement Reality

| Control | Current Mechanism | Verified? | Remaining Limitation |
|---|---|---|---|
| Deserialization (JEP 290) | `ShieldAgent` (`-javaagent:`) global `ObjectInputFilter` + `ShieldRuntimeGuards.deserializeSafely` | Live Java 17+ probe and Java 8/11 opt-in legacy JEP 290 probes PASS (52919619216) | Legacy protection explicitly refuses startup if an existing global filter is configured; does not auto-attach or protect custom serializers/non-JDK formats/per-stream overrides |
| SQL Injection | `ShieldJdbcDriver` (`jdbc:openveyra:`) proxy + `ShieldHttpFilter` | Real H2 regression + unit tests verify blocking **before** delegate execution; protect mode restricts common raw delegate access | Requires opt-in JDBC URL prefix or manual `wrap()`; does NOT automatically intercept unmodified drivers; heuristic regex fallback on non-parameterized SQL is NOT a replacement for parameterized queries |
| HTTP Request Guard | `ShieldHttpFilter` (`OncePerRequestFilter`) | Repeated-value regression + live Spring Boot counter verified | Only protects OpenVeyra's own management app today; third-party Tomcat/MVC/WebFlux/Netty adapters pending |
| JNDI / Process / SSRF / Path / Crypto / RateLimit | `ShieldEngine` + `ShieldRuntimeGuards` | Unit tests PASS | Sink interception inside unmodified third-party apps requires bytecode/container instrumentation (`OV-SHIELD-004`) |
| Dynamic Attach / Heap Dump | CLI and Python diagnostic attach denied by default; packaged systemd and Windows Studio collector launchers set `-XX:+DisableAttachMechanism` | See [diagnostic policy](../RUNTIME_DIAGNOSTICS.md) | Does not replace OS permissions or set flags on customer JVMs |
| Untrusted Agent Isolation | `AgentSandbox` (fail-closed `UNAVAILABLE` default) + `packaging/sandbox/{linux-isolate.sh,windows-isolate.ps1}` | Ubuntu 22.04 actual confined execution and Ubuntu 24.04 host-denial fail-closed tests PASS (52919116947) | Windows remains disabled pending AppContainer; broader Linux escape/resource qualification pending |
| Credential Storage | `LocalVault` (AES-256-GCM, `v1:` envelopes, scopes, rotation, audit) + `FileVaultStore` (owner-only POSIX `0600` / Windows ACLs) + real Windows DPAPI `CurrentUser` | Live Windows DPAPI round-trip & tamper-reject verified | Headless passphrase-encrypted keyfile is implemented and tested as an explicit protector; system-wide provider credential provisioning remains incomplete. Linux Secret Service and Enterprise HSM bindings remain fail-closed; Windows DPAPI is tied to OS user profile (not hardware TPM unless configured) |
| Audit Integrity | `AuditLedger` length-prefixed SHA-256 chain + truncation anchor | Unit tests PASS | Local memory/file ledger only; external immutable anchoring (SIEM/WORM/HSM) pending for high-assurance Banking deployments |
| Updates & Licensing | `UpdateVerifier` (Ed25519 + SHA-256 + anti-rollback + product binding) + `OfflineLicenseVerifier` | Exact immutable signed entitlement, expiry, tamper, revocation and unit tests PASS | Secure paid-feature activation and production signing keys / HSM / Authenticode / GPG / TUF root key compromise drills pending (`OV-RELEASE-002`) |
| Database Backup & Recovery | `H2BackupService` (online `BACKUP TO`) + `RecoveryManager` (HMAC-SHA256 authenticated manifest + atomic restore + symlink guard) | Live H2 point-in-time & wrong-HMAC tests PASS | Crash-termination test, policy anti-downgrade on restore, and HTTP/CLI wiring pending |
| AI Safety (`ai-gateway`) | `HttpAiTransport` SSRF/DNS/redirect/size/timeout/budget/Banking Mode guards; zero LLM in sync request path | Mock loopback HTTP unit tests PASS | Live Ollama/cloud adversarial prompt-injection evaluation (`OV-AI-002`) pending |

## 3. Certification & Compliance Disclaimer

OpenVeyra currently holds **ZERO** official certifications. Do NOT claim:
- Official Java SE **TCK/JCK** compatibility
- **PCI-DSS**, **SOC 2**, **ISO 27001**, **NIST**, or banking regulatory certification
- Independent **VAPT** sign-off
- **SLSA Level 3** provenance or production Authenticode/GPG signing
- Competitive benchmark superiority over Azul or Oracle without independently reproducible third-party evidence


