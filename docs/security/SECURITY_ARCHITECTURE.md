# OpenVeyra — Security & Sentinel Architecture

## Scope Boundary
Strictly focused on the **JDK, JVM, Java class libraries, and supported Java application execution environments**. Explicitly out of scope: OS firewalls, kernel packet filtering, endpoint antivirus, non-Java processes, volumetric DDoS.

## Core Modules (`security-core`)
1. **Sentinel PDP/PEP (`SentinelEngine`):** Default-deny capability authorization, strict request/argument validation, replay-protected single-use nonces, short-lived scoped tokens, execution/recursion budgets, and an emergency AI kill switch.
2. **Tamper-Evident Audit Ledger (`AuditLedger`):** Append-only SHA-256 hash-chained event records with verification API detecting insertions, deletions, or modifications. High-assurance deployments can export/anchor chain heads externally.
3. **Vault (`LocalVault`):** AES-256-GCM authenticated encrypted local credential store (`PBKDF2WithHmacSHA256` key derivation or injected master key), zero plaintext secrets on disk, secret redaction helper, fail-closed decryption. Raw credentials are never returned to AI models or untrusted agents.
4. **Secure Update Verifier (`UpdateVerifier`):** Ed25519 signature verification (`java.security.Signature`), SHA-256 file integrity checks, monotonic version downgrade protection, key revocation list enforcement.

## Explicit Limitations
- Java instrumentation alone is **not** an unbypassable boundary against JNI/native code or compromised OS administrators.
- All AI providers, custom agents, plugins, MCP servers, and workflows are treated as **untrusted**.
- Untrusted custom agent code must never execute inside the trusted Sentinel engine process (restricted OS process / Wasm isolation tracked in `OV-SENTINEL-002`).
