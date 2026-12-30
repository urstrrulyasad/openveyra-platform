# Reproducible platform build

Use a full JDK 17+ and the generated Apache Maven Wrapper 3.3.2 scripts pinned to Maven 3.9.11. The distribution checksum was independently calculated after verifying the Maven archive against its official SHA-512 manifest in CI (run 52723305743). Wrapper scripts retain upstream Apache notices.

Linux/macOS/WSL: `bash ./mvnw -B clean verify`. Windows: `mvnw.cmd -B clean verify`. The first execution needs network access to Maven Central to retrieve the pinned Maven distribution and dependencies. The wrapper distribution SHA-256 is verified. For offline builds, provision a reviewed dependency cache first; do not assume a fresh environment can build offline.

```sh
python3 scripts/check-source-style.py
bash ./mvnw -B dependency:tree
bash scripts/test-agent.sh
bash scripts/build-local.sh
python3 tests/e2e.py
```

The cross-platform CI uses real Java 21/25 on Linux x64/ARM and Windows x64. Core modules target Java 17 as demonstrated by the original matrix. The default lightweight demo does not require Maven once compiled locally. Enterprise build requires PostgreSQL for integration tests. The release qualification workflow produces aggregate CycloneDX SBOM and checksums; no registry publication or JDK distribution certification is implied. Archive timestamps and dependency versions should be fixed for byte-level reproducibility; independent repeat-build comparison remains a production gate.
