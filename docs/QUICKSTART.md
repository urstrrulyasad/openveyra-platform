# Run the OpenVeyra local MVP

This is a functional local telemetry vertical slice, **not a production release or an Azul replacement**. It does not include a modified JDK, Spring Boot, Angular, persistence, JFR capture, OSV scanning, compiler optimization or an AI model. The lightweight JDK HTTP collector and vanilla JavaScript dashboard allow real testing without third-party runtime dependencies. Planned enterprise architecture remains in ROADMAP.md.

## Requirements

Linux/macOS or Bash on Windows, full JDK 17+ (JDK 21 recommended), Python 3 for tests and demo secret generation. Maven is optional for the agent and collector artifacts. The JDK-only build produces all 3 runnable jars; the synthetic demo is not a Maven module.

```sh
bash scripts/run-demo.sh
```

Open the local URL shown in your terminal and use the generated read token. The demo workload runs continuously; Ctrl+C stops it and the collector. The generated token is only intended for this local demo. Never expose this port externally or put secrets in shell history or public repositories.

## Manual build and tests

```sh
bash scripts/build-local.sh
python3 tests/e2e.py
bash scripts/test-agent.sh
mvn -B clean verify
```

Optional browser smoke test after installing Playwright and its Chromium browser: `node tests/dashboard.cjs`. Syntax check: `node --check collector/src/main/resources/web/app.js`.

To run with your own local Java workload, start the collector with separate `OPENVEYRA_INGEST_TOKEN` and `OPENVEYRA_READ_TOKEN` environment secrets (16–128 printable non-space ASCII characters, distinct, randomly generated), optionally set `OPENVEYRA_PORT`, then run `java -jar target/local/collector.jar`. Configure your workload with `OPENVEYRA_ENDPOINT=http://127.0.0.1:8080/api/v1/metrics` and `OPENVEYRA_TOKEN` matching the ingest token, then add `-javaagent:target/local/agent.jar` before its `-jar` argument.

## API

| Method and path | Authentication | Purpose |
|---|---|---|
| GET / | none | Static console (no telemetry without read token) |
| GET /health | none | Local liveness |
| POST /api/v1/metrics | ingest bearer token | Strict v1 JSON sample |
| GET /api/v1/instances | read bearer token | Live inventory and bounded history |

Collector binds strictly to IPv4 loopback, rejects other Host or Origin values, accepts POST JSON only, validates a flat v1 schema with exact field set, rejects duplicate keys and caps payload size at 4096 bytes. In-memory history retains up to 60 samples per instance and 64 instances, with 15-minute expiry. A simple global authenticated-ingest rate limit allows 200 requests per second. Data is not persisted; restart clears it. The HTTP server is local-only, not hardened against slow clients; multi-tenant RBAC, TLS ingress, persistent storage, robust rate limits and operational health/alerting are still pending. Dashboard tokens are kept in page memory only and cleared on disconnect. Rules-based heap warning is advisory; no automated mutation.

## Validation evidence (30 Dec 2026)

- Java 21 embedded compiler and jar tool built agent, collector, demo with source/target 17. Full JDK --release 17 not locally available.
- 27 end-to-end API checks passed, including real agent telemetry, wrong-token and token-role isolation, schema validation, request size limits, origin/host protection, history and fleet capacity.
- Dashboard asset retrieval and CSP checked; JS syntax checked. Playwright browser smoke test provided but local Chromium executable was missing; browser rendering not verified locally.
- Maven XML parsed locally; [GitHub Actions run #22](https://github.com/urstrrulyasad/openveyra-platform/actions/runs/52713200734) completed successfully on Java 17, 21 and 25, including Maven build, full JDK agent tests, JAR build and 27 end-to-end API checks on each matrix job.
- No performance claims or production readiness claims. Postgres/Spring Boot/Angular and other enterprise features remain backlog.
