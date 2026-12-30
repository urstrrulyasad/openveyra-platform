#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${1:-0.1.0}"
JDK_MAJOR="${2:-21}"
DEFAULT_PORT="${3:-18021}"
AGENT_JAR="${4:-}"
OUT_DIR="${5:-$ROOT/target/installers}"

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
mkdir -p "$STAGE/DEBIAN" "$STAGE${INSTALL_DIR}/bin" "$STAGE${INSTALL_DIR}/runtime" \
  "$STAGE${INSTALL_DIR}/mgmt-runtime" "$STAGE${DATA_DIR}" "$STAGE/lib/systemd/system" \
  "$STAGE/usr/local/bin" "$OUT_DIR"

cp "$AGENT_JAR" "$STAGE${INSTALL_DIR}/bin/openveyra-agent.jar"
cp "$ROOT"/collector/target/openveyra-collector-*.jar "$STAGE${INSTALL_DIR}/bin/openveyra-collector.jar"
cp "$ROOT"/enterprise/target/openveyra-enterprise-*.jar "$STAGE${INSTALL_DIR}/bin/openveyra-enterprise.jar"
cp "$ROOT"/cli/target/openveyra-cli-*.jar "$STAGE${INSTALL_DIR}/bin/openveyra-cli.jar"
cp "$ROOT"/security-core/target/openveyra-security-core-*.jar "$STAGE${INSTALL_DIR}/bin/openveyra-security-core.jar"
cp "$ROOT"/shield-core/target/openveyra-shield-core-*.jar "$STAGE${INSTALL_DIR}/bin/openveyra-shield-core.jar"
cp "$ROOT"/ai-gateway/target/openveyra-ai-gateway-*.jar "$STAGE${INSTALL_DIR}/bin/openveyra-ai-gateway.jar"
cp "$ROOT"/agent-flow/target/openveyra-agent-flow-*.jar "$STAGE${INSTALL_DIR}/bin/openveyra-agent-flow.jar"

cat > "$STAGE/usr/local/bin/openveyra-${JDK_MAJOR}" <<EOF
#!/usr/bin/env bash
exec java -cp "${INSTALL_DIR}/bin/*" org.openveyra.cli.OpenVeyraCli "\$@"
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
ExecStart=/usr/bin/java -jar ${INSTALL_DIR}/bin/openveyra-enterprise.jar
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
Description: OpenVeyra JDK ${JDK_MAJOR} Secure AI-Native Enterprise Java Platform
 Side-by-side safe standalone distribution (port ${DEFAULT_PORT}, data ${DATA_DIR}).
 Zero mandatory Docker, Kubernetes, Helm, PostgreSQL, Python, or Node.js.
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

dpkg-deb --build "$STAGE" "$OUT"
echo "Built $OUT"
