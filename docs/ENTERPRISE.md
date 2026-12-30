# Enterprise foundation and offline diagnostics

The dependency-free local MVP remains supported. The additional Spring Boot module persists validated v1 samples to PostgreSQL via Flyway, keeps at most 64 active instances and 60 samples per instance for 15 minutes, and records bounded successful ingestion/read audit events (no credentials). A PostgreSQL advisory lock serializes capacity/retention updates across collectors. It uses distinct ingest/read bearer secrets, binds only to loopback, and rejects other host/origin values. It is not a multi-tenant OIDC/RBAC or TLS service.

## Run the persistent collector
Requires Java 17+, Maven, PostgreSQL 16 and a dedicated database/user. Supply DB credentials and unique strong bearer tokens through environment secrets:
- OPENVEYRA_DB_URL (e.g. jdbc:postgresql://127.0.0.1:5432/openveyra)
- OPENVEYRA_DB_USER, OPENVEYRA_DB_PASSWORD
- OPENVEYRA_INGEST_TOKEN, OPENVEYRA_READ_TOKEN
- OPENVEYRA_PORT (default 8080)

Run `mvn -B clean verify`, then `java -jar enterprise/target/openveyra-enterprise-0.1.0-SNAPSHOT.jar`. The same agent and dashboard use the v1 API; keep the endpoint local. For an empty disposable test database, CI builds the local JARs and runs `python3 tests/enterprise_e2e.py` to test authentication, ingestion, live agent telemetry and persistence across restart. Do not run this test on a production database.

## Offline inventory and diagnostic CLI
```sh
python3 tools/veyra.py inventory path/to/library.jar > sbom.json
python3 tools/veyra.py scan sbom.json offline-osv-array.json
python3 tools/veyra.py diagnose telemetry.json
python3 tests/test_tools.py
```
Inventory emits a CycloneDX 1.5-shaped document from archive Maven metadata; it does not inspect nested archives or claim runtime reachability. Archives without known coordinates get file SHA-256 identifiers. Scan accepts a supplied JSON array of OSV advisory objects, matches explicit affected Maven versions only and flags ranges for manual review. No network, vulnerability feed freshness, CVE completeness or exploitability guarantees. Diagnostics are deterministic rules over locally exported telemetry JSON, not a trained model. No raw dump, thread dump, configuration change or production data is transmitted.
