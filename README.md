# OpenVeyra Platform

**Open-source enterprise Java, without a mandatory subscription.**

> **Status: runnable local and database-backed monitoring / pre-alpha.** [PR #21](https://github.com/urstrrulyasad/openveyra-platform/pull/21) and [PR #22](https://github.com/urstrrulyasad/openveyra-platform/pull/22) are merged into main. [Latest PR CI](https://github.com/urstrrulyasad/openveyra-platform/actions/runs/52717509104) passed Java 17, 21, 25 and real PostgreSQL integration. This is not a production-ready JVM. OpenVeyra is a provisional name pending final brand clearance.

## Start here

- [Implementation roadmap](ROADMAP.md) — release gates and scope
- [Live issue tracker and backlog index](STATUS.md) — choose work and follow completion
- [Contribution guide](CONTRIBUTING.md) — how to claim, build, test and submit work
- [Proposed architecture](docs/ARCHITECTURE.md)
- [Available tasks](https://github.com/urstrrulyasad/openveyra-platform/issues?q=is%3Aissue+is%3Aopen+no%3Aassignee+-label%3A%22in+progress%22) | [Completed tasks](https://github.com/urstrrulyasad/openveyra-platform/issues?q=is%3Aissue+is%3Aclosed+reason%3Acompleted)

## Run it locally

Requires a full JDK 17+ and Python 3. On Bash (Linux/macOS/WSL):

```sh
bash scripts/run-demo.sh
```

Open the displayed local URL, enter the generated read token, and inspect real JVM metrics. See [Quickstart](docs/QUICKSTART.md). The demo collector is loopback-only and memory-backed. A second Spring Boot/PostgreSQL collector supports durable bounded telemetry, separate read/ingest tokens, and an audit trail; [enterprise setup and offline inventory, OSV matching and diagnostics](docs/ENTERPRISE.md). Angular, customized JDK, OIDC, full vulnerability remediation and AI remain planned.

## Planned capabilities

- OpenJDK-based distributions and security patch pipeline
- JVM agent, JFR/JMX profiling, fleet console and alerts
- Runtime dependency inventory, SBOM and vulnerability mapping
- Safe tuning, GC/JIT/AOT evaluation and reproducible benchmarks
- Kubernetes/OpenShift management, optional local AI diagnostics
- Advanced compiler/distributed compilation research only after baseline evidence

Start with a working Java agent and collector; qualify Java 21/25 runtime builds first. Compare against stock OpenJDK before claiming performance improvements. All core capabilities are intended to be free and self-hosted; infrastructure and maintenance still have real costs.

## License

Original platform work is Apache-2.0. OpenJDK-derived code, third-party dependencies and distributions retain their applicable upstream licenses and notices. This is an independent project and is not affiliated with Azul or Oracle.
