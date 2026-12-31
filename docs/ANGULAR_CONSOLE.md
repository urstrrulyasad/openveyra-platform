# Angular fleet console

The optional Angular console reads the same real v1 fleet API as the dependency-free demo dashboard. It shows active inventory, heap usage, thread count, collection time, saved samples, heap pressure and cumulative GC advisory thresholds. The alerts are computed over available samples; they are not server-side notifications. Unknown heap limits remain unavailable. No token is stored in local/session storage. Disconnect clears the in-memory credentials and cancels pending requests.

Install Node 22.14+, npm, a full JDK 17+, Maven, and PostgreSQL 16. Build and stage the UI:

    bash scripts/build-console.sh
    mvn -B clean verify

Follow [Enterprise setup](ENTERPRISE.md) to configure and launch the Spring Boot collector. Open `http://127.0.0.1:8080/console/index.html` (replace port as appropriate) and enter the read token. The static UI is served from the same origin as the API and does not require CORS. The local dependency-free demo remains unchanged.

The console unit test runs pure telemetry validation and threshold functions with Node's type stripping. CI builds Angular, packages the real collector, starts a disposable PostgreSQL database, and runs Chromium with live API requests, filtering, auth, responsive width and automated axe WCAG checks. Automated accessibility checks do not substitute for manual screen reader review. No mock telemetry is embedded; the controlled browser test seeds known fixture values through the authenticated ingestion API.

For installed Community Edition, see [run Community diagnostic agents](COMMUNITY_AGENT_WORKFLOWS.md) for real tenant-scoped read-only workflows in Studio. No separate AI provider or PostgreSQL is required for standalone H2 use.
