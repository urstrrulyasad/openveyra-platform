# Production readiness and support gate

Before an official 1.0 release, maintainers must explicitly sign off every remaining acceptance item in STATUS.md. A passing CI smoke suite alone is not sign-off.

- [ ] Validate immutable, current upstream security pins and actual source build outputs; include GPL/ClassPath notices and matching source, check legal/trademark status.
- [ ] Run jtreg/compatibility tests and qualification on target OS/architecture; do not claim JCK certification unless separately obtained.
- [ ] Repeated representative service workload with throughput, p99, error rate, CPU, RSS, GC pause, container headroom and agent overhead budgets agreed in advance. Restore prior image/flags if thresholds regress.
- [ ] Test authorization, token expiry/rotation, rate limits, tenant isolation, JWKS outage, DB outage, recovery and TLS certificate rotation. Complete independent threat-model review and penetration assessment.
- [ ] Test DB backup/restore and migration on copy of representative state, set RPO/RTO expectations, exercise documented restore and rollback. Verify audit retention/access, immutable forwarding if required.
- [ ] Verify actual OpenShift restricted SCC and CNI policy enforcement, certificate/secret management, resource limits, readiness and rolling redeployment.
- [ ] Review CycloneDX SBOM, dependency advisory sources, unresolved findings, exploitability and remediation plan; sign provenance/checksums and verify signatures from trusted workflow identity.
- [ ] Validate actual optional local AI model on synthetic fixtures and adversarial inputs; ensure no unsupported conclusions or automatic actions.
- [ ] Document support scope, supported Java/OS matrix, known limitations, upstream security monitoring, patch cadence and end-of-support dates. No invented guarantee.
- [ ] Confirm name availability plus trademark legal clearance before release branding/registry publication.

## Recovery baseline
Stop collector writers, preserve a validated encrypted backup and its metadata, restore to a separate PostgreSQL instance, run the exact corresponding collector build/migrations, verify tenant counts and sample history against expected checksums, test authenticated access and audit, then switch traffic with rollback to the previous known-good instance. Never experiment on live production data or run disposable CI fixtures on production. This is a procedure outline; measured recovery evidence is required.
