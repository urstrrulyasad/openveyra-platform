# OpenVeyra — Build and Test Guide

## 1. Prerequisites

- **Java:** JDK 17+ for Maven builds of platform modules (JDK 8 only for legacy compatibility checks; `agent-java8` cross-compiles cleanly with `--release 8` from JDK 17+).
- **Maven:** 3.9+
- **Python:** 3.10+ (for `scripts/validate_build_registry.py`, `scripts/validate_tracker.py`, and Python unit tests; NOT required by customers at runtime).
- **Node.js:** 22+ (build-time only for `console/`; NOT required by customers at runtime).
- **For real installers:** WiX Toolset (`wix`) on Windows; `dpkg-deb` on Debian/Ubuntu Linux.
- **For independent OpenJDK builds:** Boot JDK matching `build/config/jdk-versions.yaml`, `gcc` toolchain on Linux, or VS Build Tools + Cygwin/MSYS2 on Windows.

## 2. Core Build & Verification Commands

```bash
# 1. Full Maven reactor build & unit tests (all 11 modules)
mvn -B clean verify

# 2. Angular 20 Studio unit tests & production build
cd console
npm ci --no-audit --no-fund
npm run test:unit
npm run build
cd ..
# Stage static assets into Spring Boot JAR (gitignored; zero Node.js at runtime)
mkdir -p enterprise/src/main/resources/web/console
cp -R console/dist/browser/. enterprise/src/main/resources/web/console/
mvn -B -pl enterprise package -DskipTests

# 3. Validate all 5 pinned OpenJDK GA source manifests
for v in 8 11 17 21 25; do
  python3 scripts/validate_build_registry.py --jdk-version "$v" --require-pinned >/dev/null
  echo "JDK $v pin OK"
done

# 4. Validate authoritative 60-task tracker & regenerate MASTER_TASK_TRACKER.md
python3 scripts/validate_tracker.py

# 5. Python unit tests
python3 -m unittest discover -s tests -p "test_tools.py" -v
python3 -m unittest discover -s tests -p "test_local_ai.py" -v
python3 -m unittest discover -s tests -p "test_advisory_workflow.py" -v  # requires scripts/build-local.sh first for test_real_loaded_inventory
```

## 3. Parameterized JDK-Specific Packaging

### Windows (`build.ps1`)

```powershell
# Portable dev bundle (NOT an installer)
.\build.ps1 -JdkVersion 21 -Mode dev -Format bundle -AppJdkHome "C:\path\to\jdk-21"

# Dev jpackage app-image launcher (NOT an installer; marks INCOMPLETE_DEV_PACKAGE if -AppJdkHome omitted)
.\build.ps1 -JdkVersion 21 -Mode dev -Format app-image -AppJdkHome "C:\path\to\jdk-21"

# Real Windows MSI installer (FAILS if WiX is absent — zero silent fallback!)
.\build.ps1 -JdkVersion 21 -Mode dev -Format msi

# Release build (requires -JdkArtifact, pinned SHA, WiX, and real installer format)
.\build.ps1 -JdkVersion 21 -Mode release -Format msi -JdkArtifact "C:\path\to\openveyra-jdk21.zip"
```

### Linux (`build.sh`)

```bash
# Portable dev bundle
./build.sh --jdk-version 21 --mode dev --format bundle

# Real Debian/Ubuntu .deb package (requires dpkg-deb)
./build.sh --jdk-version 21 --mode dev --format deb

# Full source OpenJDK build + package
./build.sh --jdk-version 21 --mode source --format deb
```

## 4. Running Standalone Platform & Studio Locally

```bash
OPENVEYRA_PORT=18021 \
OPENVEYRA_DB_URL="jdbc:h2:file:./data/openveyra;AUTO_SERVER=FALSE" \
OPENVEYRA_INGEST_TOKEN="replace-with-random-ingest-token" \
OPENVEYRA_READ_TOKEN="replace-with-random-read-token" \
OPENVEYRA_BANKING_MODE=true \
java -jar enterprise/target/openveyra-enterprise-0.1.0-SNAPSHOT.jar
```

- Studio UI: `http://127.0.0.1:18021/console/index.html`
- Platform APIs (Bearer read token required):
  - `GET /api/v1/platform/overview`
  - `GET /api/v1/platform/jdks`
  - `GET /api/v1/platform/agents`
  - `GET /api/v1/platform/ai/providers`
  - `GET /api/v1/platform/sentinel`
  - `GET /api/v1/platform/shield`
  - `GET /api/v1/platform/license`
  - `GET /api/v1/platform/exchange`
  - `GET /api/v1/audit`

## 5. Testing Shield Java Agent Directly

```bash
java -javaagent:shield-core/target/openveyra-shield-core-0.1.0-SNAPSHOT.jar=mode=protect -jar your-app.jar
```

## 6. Minimal Optional CLI Verification

```bash
openveyra --version --json       # 10-field probed runtime identity
openveyra doctor --json          # exit 2 if app-jdk missing
openveyra status --json
openveyra diagnose --pid self --json
openveyra scan --file enterprise/target/openveyra-enterprise-0.1.0-SNAPSHOT.jar --json
openveyra optimize --json
openveyra update --json
openveyra manage license --json
openveyra manage recovery snapshot --dir ./snap --files ./shield.policy --json
openveyra manage recovery verify --dir ./snap --json
openveyra manage recovery restore --dir ./snap --target ./restored --json
```
