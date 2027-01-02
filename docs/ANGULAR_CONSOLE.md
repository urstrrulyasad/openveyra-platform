# Angular fleet console

The optional Angular console reads the same real v1 fleet API as the dependency-free demo dashboard. It shows active inventory, heap usage, thread count, collection time, saved samples, heap pressure and cumulative GC advisory thresholds. The alerts are computed over available samples; they are not server-side notifications. Unknown heap limits remain unavailable. No token is stored in local/session storage. Disconnect clears the in-memory credentials and cancels pending requests.

Install Node 22.14+, npm, a full JDK 17+, Maven, and PostgreSQL 16. Build and stage the UI:

    bash scripts/build-console.sh
    mvn -B clean verify

Follow [Enterprise setup](ENTERPRISE.md) to configure and launch the Spring Boot collector. Open `http://127.0.0.1:8080/console/index.html` (replace port as appropriate) and enter the read token. The static UI is served from the same origin as the API and does not require CORS. The local dependency-free demo remains unchanged.

The console unit test runs pure telemetry validation and threshold functions with Node's type stripping. CI builds Angular, packages the real collector, starts a disposable PostgreSQL database, and runs Chromium with live API requests, filtering, auth, responsive width and automated axe WCAG checks. Automated accessibility checks do not substitute for manual screen reader review. No mock telemetry is embedded; the controlled browser test seeds known fixture values through the authenticated ingestion API.

For installed Community Edition, see [run Community diagnostic agents](COMMUNITY_AGENT_WORKFLOWS.md) for real tenant-scoped read-only workflows in Studio. No separate AI provider or PostgreSQL is required for standalone H2 use.

## Compare and investigate JVMs

Observe ranks visible JVMs by aggregate GC time ratio, heap use or live threads.
Each instance has its own window; use the received time, sample count and window
length to judge comparability. The window stops at an uptime reset or an
out-of-order arrival. A missing or reset GC counter is unavailable, not zero.
Select a JVM ID to open its Fleet detail. No additional telemetry is collected.

In Agents, add two or more trusted telemetry agents and use Earlier/Later
before running or exporting. Parallel mode uses this order for the plan, not
a guarantee of completion order. Reordering invalidates the previous report.

Settings controls automatic refresh for this tab (5, 15, 60 seconds or paused).
Refresh now also works while paused. Pausing does not stop an in-flight request
or the collector. Disconnect clears selection, filters, credentials and settings.

## Policy review and filtered audit export

Policy review compares nine reported settings with the local Banking Mode
baseline. A difference means review is needed, not a compliance verdict.
Unavailable endpoints are shown as Unknown. The view uses one completed
collector refresh, displays the capture time, and cannot change any policy.

Audit filters the current tenant's most recent 100 events by role, action and
partial instance ID. Export filtered JSON includes UTC epoch milliseconds,
role and action only. It omits the instance ID, authorization token, filters
and other response properties. Treat the resulting timestamps and actions as
private operational data. This is not a complete or signed audit archive.
Malformed or unavailable responses disable export instead of appearing empty.
Filters and the review snapshot are cleared on disconnect.

### Reopen a schedule template

Under Agents → Schedule locally, use **Import schedule template** to edit
a Studio or local CLI schedule JSON file. Both stages must use built-in
telemetry agents currently available on the connected collector. The editor
checks size, format, interval, agent order and branch rules before changing
the form. Failed imports leave the form untouched. Successful imports
clear the target JVM. Nothing is scheduled or executed by importing a file.
To save the changes, export a new schedule and review it locally before
installing it through the management CLI.

## Review project JDK selection without uploading project paths

In the project directory on the application host, use
`openveyra jdk explain --project . --json` and save the result as a private
UTF-8 JSON file. The CLI can return a valid report with exit code 2 when no
installation or multiple installations match. Do not share the raw file; it
can include private project and installation paths.

In **JDKs → Project JDK selection**, choose the file. The panel loads on demand
and accepts only the six CLI fields, up to 64 KiB and 256 distinct candidates.
It shows the requested version, preference source, match count and previous
user default. It compares major-only and exact preferences with the last
collector inventory, reporting unavailable inventory separately from zero
matches. A project pin overrides the user preference, even after rollback.
Different hosts, users, trusted roots or discovery times can produce different
counts. Equal counts do not verify that the binaries or installations match.

This is an operator-provided snapshot, not authenticated evidence. Paths are
discarded after parsing. Studio never uploads the file, invokes a command or
changes a JDK. Clearing the review, choosing an invalid report, leaving the
tab or disconnecting removes the displayed result. Perform any changes locally
using the [JDK management CLI](COMMUNITY_QUICKSTART.md).

### On-demand capability views

Fleet remains the initial read-only view. JVM comparison (Observe), interval
trends (Performance), and offline archive review are independent deferred
Angular components. Their implementation chunks are fetched only on the
first opening of each tab. Existing tuning, JDK review, custom agent,
local AI and update recovery components also remain deferred. No external
script host or CSP relaxation is needed, and the component chunk contains
code only, not collector credentials or data.

Opening these views does not create an extra fleet poll or new API. Observe
and Performance reuse the currently retained fleet snapshot; the comparison
filter/lens and trend selection are local to their view lifetime. Archive
reports stay in memory, not storage or an upload. Leaving the tab or
disconnecting destroys the report and invalidates any outstanding file
read; re-opening starts fresh. These three views show an accessible loading or
failure message if a deferred asset is unavailable. Automated browser
acceptance verifies asset requests occur on tab entry, preserves the
existing CLI/CSV report formats and checks delayed file-read cleanup.
