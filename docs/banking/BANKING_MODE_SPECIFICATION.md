# OpenVeyra — Banking Mode Specification

Banking Mode is available in **Community Edition** at zero cost. It enforces air-gapped, deterministic, auditable operation without claiming regulatory certification.

## Mandatory Community Banking Mode Controls
- **Zero internet requirement:** Runs completely offline after installation.
- **External telemetry disabled:** Zero outbound metrics/diagnostics by default.
- **External AI disabled by default:** Only explicitly approved local/VPC endpoints may be enabled.
- **Signed offline updates only:** Ed25519 signature + SHA-256 + downgrade protection + revocation check (`security-core`).
- **Restricted diagnostics:** Dynamic attach and unauthorized heap dumps disabled by default; allowlisted aggregates only.
- **Deterministic Shield enforcement:** Zero LLM in synchronous request path; fail-closed on mandatory `protect` policies.
- **Sensitive data protection:** Typed allowlisted DTOs for AI/telemetry (never raw dumps, PAN, CVV, PIN, OTP, tokens, keys).
- **Tamper-evident audit:** SHA-256 hash-chained audit ledger (`SentinelAuditLog`).
- **Safe recovery:** Verified snapshots, atomic JDK/policy rollback.
- **Transaction integrity:** AI agents are strictly forbidden from executing financial transactions or mutating banking business data.

## Additional Enterprise Banking Mode Controls
- Maker-checker approval cryptographically bound to exact target, operation, parameters, and expiry.
- Centralized governance (AD/LDAP/SAML, MFA, RBAC+ABAC, JIT, segregation of duties).
- Fleet-wide mTLS management and immutable centralized audit / SIEM forwarding.
