# Security policy

OpenVeyra is pre-alpha, not a production-certified distribution. Do not rely on it for production or regulated workloads without independent security review and qualification. No commercial support or patch SLA is promised.

## Reporting
Use the repository's private vulnerability reporting feature if enabled. If unavailable, open a public issue requesting a secure reporting channel without exploits, credentials, private logs or sensitive details. Maintainers should acknowledge, triage, reproduce using synthetic fixtures, coordinate remediation and disclosure, and publish affected/fixed versions only after review. Never upload production JVM dumps, tokens or banking data.

## Supported scope
The current development branch is the only maintained platform version. Upstream OpenJDK experimental pins are not a security patch guarantee. Review upstream quarterly/emergency releases and advisories, update immutable pins via reviewed PRs, rebuild and run qualification. Track unresolved vulnerabilities as issues with confidence, owner and evidence. Do not present unmatched advisories as safe.

See [architecture/threat assumptions](docs/ARCHITECTURE.md), [OIDC/TLS](docs/OIDC_TLS.md), [diagnostics](docs/RUNTIME_DIAGNOSTICS.md), and [production gates](docs/PRODUCTION_READINESS.md).
