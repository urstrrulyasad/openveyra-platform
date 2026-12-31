# OpenVeyra Platform

**Open-source enterprise Java, without a mandatory subscription.**

> **Community Edition — engineering preview.** OpenVeyra packages a full OpenJDK application runtime and optional local Studio, telemetry and diagnostic tools in one installer per Java version. Native source builds and development installer tests have passed independently; public releases require the complete candidate matrix and maintainer review. Not production-certified or trademark-cleared.

## Get OpenVeyra Community

- [Official project website](https://urstrrulyasad.github.io/openveyra-platform/)
- [Downloads and JDK choices](https://urstrrulyasad.github.io/openveyra-platform/downloads.html)
- [GitHub Releases](https://github.com/urstrrulyasad/openveyra-platform/releases)
- **[Community installation and usage](docs/COMMUNITY_QUICKSTART.md)**

Choose JDK **8, 11, 17, 21 or 25** for Windows x64 (offline EXE/MSI) or Debian/Ubuntu amd64 (DEB). Each complete package includes the chosen application JDK, separate private Java 21 management runtime, embedded H2, Studio, and optional CLI/agent. Use ordinary `java` and `javac` immediately after installation. No separate Java download, database server, container platform, AI key or paid license is required to run Java. Management and monitoring are opt-in.

The first Community candidate is a non-production engineering preview. If the release page is empty, a public installer is not yet available. The [native candidate workflow](docs/distribution/COMMUNITY_PREVIEW_RELEASE.md) builds and verifies all 15 installer files before preparing an optional draft; the release is not published automatically.

## Contribute

- [Implementation roadmap](ROADMAP.md) and [status tracker](STATUS.md)
- [Contribution guide](CONTRIBUTING.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Open tasks](https://github.com/urstrrulyasad/openveyra-platform/issues?q=is%3Aissue+is%3Aopen)

## Build and run from source (contributors)

Requires a full JDK 17+ and Python 3. On Bash (Linux/macOS/WSL):

```sh
bash scripts/run-demo.sh
```

Open the displayed local URL, enter the generated read token, and inspect real JVM metrics. See [Quickstart](docs/QUICKSTART.md). The demo collector is loopback-only and memory-backed. A second Spring Boot/PostgreSQL collector supports durable bounded telemetry, separate read/ingest tokens, and an audit trail; [enterprise setup and offline inventory, OSV matching and diagnostics](docs/ENTERPRISE.md). The optional [Angular console](docs/ANGULAR_CONSOLE.md), [OIDC/TLS tenant configuration](docs/OIDC_TLS.md), [runtime diagnostics and benchmarks](docs/RUNTIME_DIAGNOSTICS.md), and [OpenJDK source build](docs/OPENJDK_BUILD.md) are available. Offline advisory matching and scoped AI gateway components are implemented; production qualification and end-to-end configuration remain open.

## Development direction

- OpenJDK-based distributions and security patch pipeline
- JVM agent, JFR/JMX profiling, fleet console and alerts
- Runtime dependency inventory, SBOM and vulnerability mapping
- Safe tuning, GC/JIT/AOT evaluation and reproducible benchmarks
- Kubernetes/OpenShift management, optional local AI diagnostics
- Advanced compiler/distributed compilation research only after baseline evidence

Start with a working Java agent and collector; qualify Java 21/25 runtime builds first. Compare against stock OpenJDK before claiming performance improvements. All core capabilities are intended to be free and self-hosted; infrastructure and maintenance still have real costs.

## License

Original platform work is Apache-2.0. OpenJDK-derived code, third-party dependencies and distributions retain their applicable upstream licenses and notices. This is an independent project and is not affiliated with Azul or Oracle.
