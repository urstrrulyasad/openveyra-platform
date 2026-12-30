#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${1:-0.1.0}"
MODE="${2:-standard}"
PKG_NAME="openveyra"
[[ "$MODE" == "offline" ]] && PKG_NAME="openveyra-offline"
STAGE="$ROOT/target/deb-stage/${PKG_NAME}_${VERSION}_amd64"
OUT="$ROOT/target/installers/${PKG_NAME}_${VERSION}_amd64.deb"

command -v dpkg-deb >/dev/null || { echo "ERROR: dpkg-deb required (Debian/Ubuntu host)" >&2; exit 1; }

rm -rf "$STAGE"
mkdir -p "$STAGE/DEBIAN" "$STAGE/opt/openveyra/bin" "$STAGE/opt/openveyra/jdks" \
  "$STAGE/var/lib/openveyra" "$STAGE/lib/systemd/system" "$STAGE/usr/local/bin" "$ROOT/target/installers"

cp "$ROOT"/agent/target/openveyra-agent-*.jar "$STAGE/opt/openveyra/bin/openveyra-agent.jar"
cp "$ROOT"/agent-java8/target/openveyra-agent-java8-*.jar "$STAGE/opt/openveyra/bin/openveyra-agent-java8.jar"
cp "$ROOT"/collector/target/openveyra-collector-*.jar "$STAGE/opt/openveyra/bin/openveyra-collector.jar"
cp "$ROOT"/enterprise/target/openveyra-enterprise-*.jar "$STAGE/opt/openveyra/bin/openveyra-enterprise.jar"
cp "$ROOT"/cli/target/openveyra-cli-*.jar "$STAGE/opt/openveyra/bin/openveyra-cli.jar"
cp "$ROOT"/security-core/target/openveyra-security-core-*.jar "$STAGE/opt/openveyra/bin/openveyra-security-core.jar"

cat > "$STAGE/usr/local/bin/openveyra" <<'EOF'
#!/usr/bin/env bash
exec java -jar /opt/openveyra/bin/openveyra-cli.jar "$@"
EOF
chmod 0755 "$STAGE/usr/local/bin/openveyra"

cat > "$STAGE/lib/systemd/system/openveyra.service" <<'EOF'
[Unit]
Description=OpenVeyra Enterprise Java Platform Collector (Standalone)
After=network.target

[Service]
Type=simple
User=openveyra
Group=openveyra
WorkingDirectory=/var/lib/openveyra
Environment=OPENVEYRA_BIND_ADDRESS=127.0.0.1
Environment=OPENVEYRA_PORT=8080
EnvironmentFile=-/etc/openveyra/openveyra.env
ExecStart=/usr/bin/java -jar /opt/openveyra/bin/openveyra-enterprise.jar
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/openveyra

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
Description: Secure AI-Native Enterprise Java Platform (standalone, zero external deps)
 Includes independent OpenVeyra agents (JDK 8/11 and 17+), pure-Java CLI,
 Sentinel/Vault/Secure Update core, and standalone H2-backed collector.
 Does not require Docker, Kubernetes, Helm, PostgreSQL, Python, or Node.js.
EOF

cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -e
if ! id -u openveyra >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin openveyra
fi
chown -R openveyra:openveyra /var/lib/openveyra
chmod 0750 /var/lib/openveyra
EOF
chmod 0755 "$STAGE/DEBIAN/postinst"

dpkg-deb --build "$STAGE" "$OUT"
echo "Built $OUT"
echo "NOTE: Production releases MUST be GPG-signed with APT InRelease metadata."
