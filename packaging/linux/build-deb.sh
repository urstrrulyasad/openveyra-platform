#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${1:-0.1.0}"
JDK_MAJOR="${2:-21}"
DEFAULT_PORT="${3:-18021}"
AGENT_JAR="${4:-}"
OUT_DIR="${5:-$ROOT/target/installers}"
APP_JDK_HOME="${6:-}"
MGMT_RUNTIME_HOME="${7:-}"
case "$JDK_MAJOR" in 8|11|17|21|25) ;; *) echo "Unsupported JDK major" >&2; exit 2;; esac
[[ "$VERSION" =~ ^[0-9][0-9A-Za-z.+~:-]*$ && "$DEFAULT_PORT" =~ ^[0-9]{1,5}$ ]] || { echo "Invalid package version or port" >&2; exit 2; }
if [[ -n "$APP_JDK_HOME" || -n "$MGMT_RUNTIME_HOME" ]]; then
  [[ -n "$APP_JDK_HOME" && -n "$MGMT_RUNTIME_HOME" ]] || { echo "Both runtime homes are required" >&2; exit 3; }
  [[ "$(uname -m)" == x86_64 ]] || { echo "Linux DEV fixture currently requires amd64" >&2; exit 3; }
fi

PKG_NAME="openveyra-${JDK_MAJOR}"
INSTALL_DIR="/opt/openveyra/jdk-${JDK_MAJOR}"
DATA_DIR="/var/lib/openveyra/jdk-${JDK_MAJOR}"
STAGE="$ROOT/target/deb-stage/${PKG_NAME}_${VERSION}_amd64"
OUT="$OUT_DIR/${PKG_NAME}_${VERSION}_amd64.deb"

command -v dpkg-deb >/dev/null || { echo "ERROR: dpkg-deb required (Debian/Ubuntu host)" >&2; exit 1; }
if [[ -z "$AGENT_JAR" ]]; then
  if (( JDK_MAJOR < 17 )); then
    AGENT_JAR="$(ls "$ROOT"/agent-java8/target/openveyra-agent-java8-*.jar | head -1)"
  else
    AGENT_JAR="$(ls "$ROOT"/agent/target/openveyra-agent-*.jar | head -1)"
  fi
fi

rm -rf "$STAGE"
mkdir -p "$STAGE/DEBIAN" "$STAGE${INSTALL_DIR}/bin" \
  "$STAGE${DATA_DIR}" "$STAGE/lib/systemd/system" \
  "$STAGE/usr/local/bin" "$OUT_DIR"

cp "$AGENT_JAR" "$STAGE${INSTALL_DIR}/bin/openveyra-agent.jar"
cp "$ROOT"/collector/target/openveyra-collector-*.jar "$STAGE${INSTALL_DIR}/bin/openveyra-collector.jar"
cp "$ROOT"/enterprise/target/openveyra-enterprise-*.jar "$STAGE${INSTALL_DIR}/bin/openveyra-enterprise.jar"
cp "$ROOT"/cli/target/openveyra-cli-*.jar "$STAGE${INSTALL_DIR}/bin/openveyra-cli.jar"
cp "$ROOT"/security-core/target/openveyra-security-core-*.jar "$STAGE${INSTALL_DIR}/bin/openveyra-security-core.jar"
cp "$ROOT"/shield-core/target/openveyra-shield-core-*.jar "$STAGE${INSTALL_DIR}/bin/openveyra-shield-core.jar"
cp "$ROOT"/ai-gateway/target/openveyra-ai-gateway-*.jar "$STAGE${INSTALL_DIR}/bin/openveyra-ai-gateway.jar"
cp "$ROOT"/agent-flow/target/openveyra-agent-flow-*.jar "$STAGE${INSTALL_DIR}/bin/openveyra-agent-flow.jar"

LABEL="INCOMPLETE_DEV_PACKAGE"
JAVA_LAUNCHER="/usr/bin/java"
if [[ -n "$APP_JDK_HOME" ]]; then
  python3 "$ROOT/scripts/stage_dev_runtimes.py" --major "$JDK_MAJOR" --app "$APP_JDK_HOME" \
    --management "$MGMT_RUNTIME_HOME" --install "$STAGE${INSTALL_DIR}" \
    --enterprise-jar "$STAGE${INSTALL_DIR}/bin/openveyra-enterprise.jar"
  LABEL="DEV-FIXTURE-NOT-FOR-RELEASE"
  JAVA_LAUNCHER="${INSTALL_DIR}/mgmt-runtime/bin/java"
fi
cat > "$STAGE${INSTALL_DIR}/openveyra-runtime.properties" <<EOF
selectedJdkMajor=${JDK_MAJOR}
buildMode=dev
appJdkDir=app-jdk
qualificationStatus=${LABEL}
EOF

cat > "$STAGE/usr/local/bin/openveyra-${JDK_MAJOR}" <<EOF
#!/usr/bin/env bash
exec "${JAVA_LAUNCHER}" -Dopenveyra.home="${INSTALL_DIR}" -Dopenveyra.port="${DEFAULT_PORT}" -cp "${INSTALL_DIR}/bin/*" org.openveyra.cli.OpenVeyraCli "\$@"
EOF
chmod 0755 "$STAGE/usr/local/bin/openveyra-${JDK_MAJOR}"

cat > "$STAGE/lib/systemd/system/openveyra-${JDK_MAJOR}.service" <<EOF
[Unit]
Description=OpenVeyra JDK ${JDK_MAJOR} Platform Collector (Standalone)
After=network.target

[Service]
Type=simple
User=openveyra
Group=openveyra
WorkingDirectory=${DATA_DIR}
Environment=OPENVEYRA_BIND_ADDRESS=127.0.0.1
Environment=OPENVEYRA_PORT=${DEFAULT_PORT}
EnvironmentFile=-/etc/openveyra/jdk-${JDK_MAJOR}.env
ExecStart=${JAVA_LAUNCHER} -Dopenveyra.home=${INSTALL_DIR} -jar ${INSTALL_DIR}/bin/openveyra-enterprise.jar
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${DATA_DIR}

[Install]
WantedBy=multi-user.target
EOF

cat > "$STAGE/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: java
Priority: optional
Architecture: amd64
Maintainer: OpenVeyra Project <security@openveyra.org>
Description: OpenVeyra JDK ${JDK_MAJOR} development fixture (${LABEL})
 Side-by-side package layout (port ${DEFAULT_PORT}, data ${DATA_DIR}).
 Not qualified for production distribution.
EOF

cat > "$STAGE/DEBIAN/postinst" <<EOF
#!/usr/bin/env bash
set -e
if ! id -u openveyra >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin openveyra
fi
chown -R openveyra:openveyra "${DATA_DIR}"
chmod 0750 "${DATA_DIR}"
EOF
chmod 0755 "$STAGE/DEBIAN/postinst"

dpkg-deb --root-owner-group --build "$STAGE" "$OUT"
echo "Built $OUT"
