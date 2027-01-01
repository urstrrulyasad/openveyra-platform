#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
JDK_VERSION=""
MODE="dev"
PLATFORM_VERSION="0.1.0-SNAPSHOT"
PACKAGE_VERSION=""
FORMAT="bundle"
OUTPUT_DIR=""
JDK_ARTIFACT=""
APP_JDK_HOME=""
MGMT_RUNTIME_HOME=""
SKIP_MAVEN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --jdk-version) JDK_VERSION="${2:-}"; shift 2 ;;
    --mode) MODE="${2:-}"; shift 2 ;;
    --package-version) PACKAGE_VERSION="${2:?package version required}"; shift 2 ;;
    --platform-version) PLATFORM_VERSION="${2:-}"; shift 2 ;;
    --format) FORMAT="${2:-}"; shift 2 ;;
    --output-dir) OUTPUT_DIR="${2:-}"; shift 2 ;;
    --app-jdk-home) APP_JDK_HOME="${2:-}"; shift 2 ;;
    --mgmt-runtime-home) MGMT_RUNTIME_HOME="${2:-}"; shift 2 ;;
    --jdk-artifact) JDK_ARTIFACT="${2:-}"; shift 2 ;;
    --skip-maven) SKIP_MAVEN=1; shift ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$JDK_VERSION" ]] || { echo "Usage: ./build.sh --jdk-version <8|11|17|21|25> [--mode dev|package-only|source|release] [--format bundle|deb] [--app-jdk-home <dir> --mgmt-runtime-home <dir>]" >&2; exit 2; }
[[ -n "$OUTPUT_DIR" ]] || OUTPUT_DIR="$ROOT/target/dist/jdk${JDK_VERSION}"
case "$MODE" in dev|package-only|source|release) ;; *) echo "ERROR: unsupported mode: $MODE" >&2; exit 2;; esac
case "$FORMAT" in bundle|deb) ;; *) echo "ERROR: unsupported format: $FORMAT" >&2; exit 2;; esac

if [[ -n "$PACKAGE_VERSION" ]]; then
  [[ "$MODE" == dev && "$FORMAT" == deb && "$PACKAGE_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-0rc[1-9][0-9]{0,2}|-[1-9][0-9]{0,2})?$ ]] || {
    echo "ERROR: --package-version requires a numeric development DEB version, optionally with a 0rcN revision." >&2; exit 2;
  }
else
  PACKAGE_VERSION="${PLATFORM_VERSION%-SNAPSHOT}"
fi

REQ_FLAG=()
[[ "$MODE" == "release" || "$MODE" == "source" ]] && REQ_FLAG=(--require-pinned)
CFG_JSON="$(python3 "$ROOT/scripts/validate_build_registry.py" --jdk-version "$JDK_VERSION" "${REQ_FLAG[@]}")"
eval "$(python3 -c '
import json, shlex, sys
d=json.loads(sys.stdin.read())
for k in ("major","securityUpdate","pinnedCommit","bootJdkMajor","altBootJdkMajor","agentArtifact","debPackageName","defaultPort"):
    print(f"{k.upper()}={shlex.quote(str(d[k]))}")
' <<<"$CFG_JSON")"

echo "=== OpenVeyra Parameterized Build ==="
echo "  Mode                  : $MODE"
echo "  Platform version      : $PLATFORM_VERSION"
echo "  Role 1 - Boot JDK     : JDK $BOOTJDKMAJOR (or $ALTBOOTJDKMAJOR)"
echo "  Role 2 - App JDK      : JDK $MAJOR ($SECURITYUPDATE, commit=$PINNEDCOMMIT)"
echo "  Role 3 - Mgmt Runtime : Private JDK 17+ jlink runtime (never overrides JAVA_HOME)"
echo "  DEB package name      : $DEBPACKAGENAME"
echo "  Default service port  : $DEFAULTPORT"

if [[ "$MODE" == "release" || "$MODE" == "package-only" ]]; then
  echo "ERROR: Verified app-JDK archive and private management-runtime packaging is not yet implemented on Linux; refusing to generate a release or package-only artifact." >&2
  exit 3
fi
if [[ -n "$JDK_ARTIFACT" ]]; then
  echo "ERROR: --jdk-artifact is not consumed by the current development/source build; refusing to ignore it." >&2
  exit 3
fi
if [[ -n "$APP_JDK_HOME" || -n "$MGMT_RUNTIME_HOME" ]]; then
  if [[ -z "$APP_JDK_HOME" || -z "$MGMT_RUNTIME_HOME" || "$MODE" != "dev" || "$FORMAT" != "deb" ]]; then
    echo "ERROR: both runtime homes are required together for a DEV DEB; no other mode/format may consume them." >&2
    exit 3
  fi
fi
if [[ "$MODE" == "source" ]]; then
  bash "$ROOT/runtime/build-openjdk.sh" "$MAJOR" build "$OUTPUT_DIR/jdk-runtime" "$PINNEDCOMMIT"
  echo "Source build only; no installer produced."
  exit 0
fi

if [[ "$SKIP_MAVEN" != "1" ]]; then
  mvn -f "$ROOT/pom.xml" -B package -DskipTests
fi

mkdir -p "$OUTPUT_DIR"
if [[ "$FORMAT" == "deb" ]]; then
  bash "$ROOT/packaging/linux/build-deb.sh" "$PACKAGE_VERSION" "$MAJOR" "$DEFAULTPORT" "$ROOT/$AGENTARTIFACT" "$OUTPUT_DIR" "$APP_JDK_HOME" "$MGMT_RUNTIME_HOME"
else
  STAGE="$OUTPUT_DIR/stage"
  rm -rf "$STAGE"
  mkdir -p "$STAGE/bin"
  cp "$ROOT/$AGENTARTIFACT" "$STAGE/bin/openveyra-agent.jar"
  cp "$ROOT/cli/target/openveyra-cli-${PLATFORM_VERSION}.jar" "$STAGE/bin/openveyra-cli.jar"
  cp "$ROOT/security-core/target/openveyra-security-core-${PLATFORM_VERSION}.jar" "$STAGE/bin/openveyra-security-core.jar"
  cp "$ROOT/shield-core/target/openveyra-shield-core-${PLATFORM_VERSION}.jar" "$STAGE/bin/openveyra-shield-core.jar"
  cp "$ROOT/ai-gateway/target/openveyra-ai-gateway-${PLATFORM_VERSION}.jar" "$STAGE/bin/openveyra-ai-gateway.jar"
  cp "$ROOT/agent-flow/target/openveyra-agent-flow-${PLATFORM_VERSION}.jar" "$STAGE/bin/openveyra-agent-flow.jar"
  cp "$ROOT/collector/target/openveyra-collector-${PLATFORM_VERSION}.jar" "$STAGE/bin/openveyra-collector.jar"
  cp "$ROOT/enterprise/target/openveyra-enterprise-${PLATFORM_VERSION}.jar" "$STAGE/bin/openveyra-enterprise.jar"
  printf '%s\n' "$CFG_JSON" > "$STAGE/manifest.json"
  echo "PASS: Staged bundle at $STAGE"
fi
