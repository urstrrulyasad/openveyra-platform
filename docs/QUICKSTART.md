# OpenVeyra quick start

## Install the self-contained development package

Select the application JDK major (8, 11, 17, 21 or 25). A physically bundled package includes its own Java compiler and JVM, private management runtime, platform components and Studio; no separate Java installation is needed.

- [Windows installer and local Studio](distribution/WINDOWS_LOCAL_STUDIO.md) — select the installed JDK-specific Start Menu shortcut when Studio is needed.
- [Linux bundled DEB](distribution/LINUX_DEV_BUNDLE.md) and [service lifecycle](distribution/LINUX_SERVICE_LIFECYCLE.md) — install the selected package and start its optional local service when needed.
- [Public download and usage guide](https://urstrrulyasad.github.io/openveyra-platform/downloads.html).

Development artifacts are unsigned previews for isolated evaluation, not certified or production-qualified releases. Standard Java execution does not require Studio, AI credentials, or a separate database.

## Developer-only lightweight telemetry demo

The following lightweight demo is a functional local telemetry vertical slice, **not the full bundled platform**. This intentionally JDK-only demo does not include the separate Spring Boot collector or Angular Studio, embedded persistence, or the other platform components. The lightweight JDK HTTP collector and vanilla JavaScript dashboard allow real testing without third-party runtime dependencies. The installed-package guides above cover the full development bundle.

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
- No performance or production readiness claims. This historical evidence covers the lightweight demo only; it is not a current assessment of the full platform.
