#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${1:-0.1.0}"
JDK_MAJOR="${2:-21}"
AGENT_JAR="${4:-}"
OUT_DIR="${5:-$ROOT/target/installers}"
APP_JDK_HOME="${6:-}"
MGMT_RUNTIME_HOME="${7:-}"
case "$JDK_MAJOR" in 8|11|17|21|25) ;; *) echo "Unsupported JDK major" >&2; exit 2;; esac
[[ "$VERSION" =~ ^[0-9][0-9A-Za-z.+~:-]*$ ]] || { echo "Invalid package version" >&2; exit 2; }
# Resolve before staging, including when invoked directly without build.sh.
DEFAULT_PORT="$(python3 "$ROOT/scripts/validate_build_registry.py" --jdk-version "$JDK_MAJOR" --deb-port="${3:-}")"
if [[ -n "$APP_JDK_HOME" || -n "$MGMT_RUNTIME_HOME" ]]; then
  [[ -n "$APP_JDK_HOME" && -n "$MGMT_RUNTIME_HOME" ]] || { echo "Both runtime homes are required" >&2; exit 3; }
  [[ "$(uname -m)" == x86_64 ]] || { echo "Linux DEV fixture currently requires amd64" >&2; exit 3; }
fi

PKG_NAME="openveyra-${JDK_MAJOR}"
INSTALL_DIR="/opt/openveyra/jdk-${JDK_MAJOR}"
DATA_DIR="/var/lib/openveyra/jdk-${JDK_MAJOR}"
SERVICE_USER="openveyra-${JDK_MAJOR}"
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

# Optional untrusted-agent isolation. This compiled helper is shipped with the
# package; bubblewrap is a separately suggested OS tool, never needed for Java.
command -v cc >/dev/null || { echo "C compiler required to build the sandbox filter" >&2; exit 1; }
cc -std=c11 -D_GNU_SOURCE -O2 -Wall -Wextra -Werror \
  "$ROOT/packaging/sandbox/seccomp-filter.c" -o "$STAGE${INSTALL_DIR}/bin/openveyra-seccomp-filter"
install -m 0755 "$ROOT/packaging/sandbox/linux-isolate.sh" "$STAGE${INSTALL_DIR}/bin/openveyra-linux-isolate"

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
packageVersion=${VERSION}
appJdkDir=app-jdk
qualificationStatus=${LABEL}
EOF

cat > "$STAGE/usr/local/bin/openveyra-${JDK_MAJOR}" <<EOF
#!/usr/bin/env bash
exec "${JAVA_LAUNCHER}" -Dopenveyra.home="${INSTALL_DIR}" -Dopenveyra.port="${DEFAULT_PORT}" -cp "${INSTALL_DIR}/bin/*" org.openveyra.cli.OpenVeyraCli "\$@"
EOF
chmod 0755 "$STAGE/usr/local/bin/openveyra-${JDK_MAJOR}"

# A desktop session is optional. Never run a browser at install time or start
# a system unit from the session. The shortcut has no arguments or credentials.
if [[ -n "$APP_JDK_HOME" ]]; then
  mkdir -p "$STAGE/usr/share/applications"
  cat > "$STAGE${INSTALL_DIR}/bin/studio-menu" <<EOF
#!/bin/sh
set -eu
user_id="\$(/usr/bin/id -u)"
[ "\$#" -eq 0 ] && [ "\$user_id" -gt 0 ] || exit 2
if ! /usr/bin/systemctl --system is-active --quiet ${PKG_NAME}.service; then
  if [ -x /usr/bin/notify-send ]; then
    /usr/bin/notify-send 'OpenVeyra JDK ${JDK_MAJOR} Studio' 'The local collector is unavailable. Ask your administrator to check ${PKG_NAME}.service.'
  fi
  exit 1
fi
exec /usr/bin/xdg-open 'http://127.0.0.1:${DEFAULT_PORT}/console/index.html'
EOF
  chmod 0755 "$STAGE${INSTALL_DIR}/bin/studio-menu"
  cat > "$STAGE/usr/share/applications/${PKG_NAME}-studio.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=OpenVeyra JDK ${JDK_MAJOR} Studio
Comment=Open the local JDK ${JDK_MAJOR} collector on port ${DEFAULT_PORT}
TryExec=/usr/bin/xdg-open
Exec=${INSTALL_DIR}/bin/studio-menu
Icon=utilities-system-monitor
Terminal=false
Categories=Development;Java;
EOF
  chmod 0644 "$STAGE/usr/share/applications/${PKG_NAME}-studio.desktop"
fi

cat > "$STAGE/lib/systemd/system/openveyra-${JDK_MAJOR}.service" <<EOF
[Unit]
Description=OpenVeyra JDK ${JDK_MAJOR} Platform Collector (Standalone)
After=network.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${DATA_DIR}
Environment=OPENVEYRA_BIND_ADDRESS=127.0.0.1
Environment=OPENVEYRA_BANKING_MODE=true
Environment=OPENVEYRA_PORT=${DEFAULT_PORT}
EnvironmentFile=/etc/openveyra/jdk-${JDK_MAJOR}.env
ExecStart=${JAVA_LAUNCHER} -XX:+DisableAttachMechanism -Dopenveyra.home=${INSTALL_DIR} -jar ${INSTALL_DIR}/bin/openveyra-enterprise.jar
Restart=on-failure
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${DATA_DIR}

[Install]
WantedBy=multi-user.target
EOF

collector_hash="$(sha256sum < "$STAGE${INSTALL_DIR}/bin/openveyra-enterprise.jar")"
collector_hash="${collector_hash%% *}"
[[ "$collector_hash" =~ ^[0-9a-f]{64}$ ]]
cat > "$STAGE/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: java
Priority: optional
Architecture: amd64
X-OpenVeyra-Collector-SHA256: ${collector_hash}
Suggests: bubblewrap (>= 0.8)
Maintainer: OpenVeyra Project <security@openveyra.org>
Description: OpenVeyra JDK ${JDK_MAJOR} development fixture (${LABEL})
 Side-by-side package layout (port ${DEFAULT_PORT}, data ${DATA_DIR}).
 Not qualified for production distribution.
EOF

# Provision private credentials, but never silently start or enable a service.
# Service identities are unique per JDK major, so one collector cannot read another's state.
cat > "$STAGE/DEBIAN/postinst" <<EOF
#!/usr/bin/env bash
set -euo pipefail
# An abort is not a fresh configuration. Preserve the operator's credentials,
# data ownership and boot enablement; reload restored unit definitions only.
case "\$1" in
  configure) ;;
  abort-upgrade|abort-remove|abort-deconfigure)
    if [ -d /run/systemd/system ]; then
      systemctl daemon-reload
    fi
    exit 0
    ;;
  *) exit 0 ;;
esac
if [ ! -d "${DATA_DIR}" ] || [ -L "${DATA_DIR}" ]; then
  echo "Unsafe or missing OpenVeyra service directory; restore the package directory before configuring this package." >&2
  exit 1
fi
# The leaf may be a physical directory under a symbolic-link ancestor.
# Refuse the redirected tree before provisioning or changing ownership.
if ! physical_data="\$(cd -P -- "${DATA_DIR}" && pwd -P)" || [[ "\$physical_data" != "${DATA_DIR}" ]]; then
  echo "Redirected OpenVeyra service storage refused; restore the physical package directory before configuring." >&2
  exit 1
fi
# Never follow redirected or malformed state during package configuration.
# Both database and agent workspace ownership require explicit migration.
for child in "${DATA_DIR}/data" "${DATA_DIR}/agent-workspaces"; do
  if [ -L "\$child" ] || { [ -e "\$child" ] && [ ! -d "\$child" ]; }; then
    echo "Unsafe existing OpenVeyra service storage; restore a physical directory before configuring this package." >&2
    exit 1
  fi
  if [ -d "\$child" ] && [ "\$(stat -c %U "\$child")" != "${SERVICE_USER}" ]; then
    echo "Existing data needs a backed-up service-account migration before configuring this package." >&2
    exit 1
  fi
done
if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "${SERVICE_USER}"
fi
chown --no-dereference "${SERVICE_USER}:${SERVICE_USER}" "${DATA_DIR}"
chmod 0750 "${DATA_DIR}"
test ! -L "${DATA_DIR}/agent-workspaces"
install -d -m 0700 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "${DATA_DIR}/agent-workspaces"
ENV_FILE="/etc/openveyra/jdk-${JDK_MAJOR}.env"
EOF
cat >> "$STAGE/DEBIAN/postinst" <<'EOF'
# The service's credentials are unique per installed JDK. Work only inside
# a physical root-controlled directory and never replace operator state.
config_dir=/etc/openveyra
umask 077
if [[ ! -e "$config_dir" && ! -L "$config_dir" ]]; then
  install -d -m 0750 -o root -g root "$config_dir"
fi
[[ -d "$config_dir" && ! -L "$config_dir" && "$(stat -c %u "$config_dir")" == 0 ]] ||
  { echo 'Unsafe OpenVeyra configuration directory' >&2; exit 1; }
dir_mode="$(stat -c %a "$config_dir")"
[[ "$dir_mode" =~ ^[0-7]{3,4}$ ]] && (( (8#$dir_mode & 8#022) == 0 )) ||
  { echo 'Writable OpenVeyra configuration directory refused' >&2; exit 1; }
if [[ ! -e "$ENV_FILE" && ! -L "$ENV_FILE" ]]; then
  tmp="$(mktemp "$config_dir/.credentials.XXXXXXXX")"
  trap 'rm -f -- "$tmp"' EXIT
  ingest="$(od -An -N32 -tx1 /dev/urandom | tr -d '[:space:]')"
  read_token="$(od -An -N32 -tx1 /dev/urandom | tr -d '[:space:]')"
  [[ "$ingest" =~ ^[0-9a-f]{64}$ && "$read_token" =~ ^[0-9a-f]{64}$ && "$ingest" != "$read_token" ]]
  printf 'OPENVEYRA_INGEST_TOKEN=%s\nOPENVEYRA_READ_TOKEN=%s\n' "$ingest" "$read_token" > "$tmp"
  unset ingest read_token
  chmod 0600 "$tmp"
  # Publish atomically without overwrite. A racing existing file fails closed.
  ln -T -- "$tmp" "$ENV_FILE"
  rm -f -- "$tmp"
  trap - EXIT
fi
[[ -f "$ENV_FILE" && ! -L "$ENV_FILE" && "$(stat -c '%u:%a:%h' "$ENV_FILE")" == 0:600:1 ]] ||
  { echo 'Unsafe existing OpenVeyra credentials file; review permissions and ownership' >&2; exit 1; }
# Preserve existing credentials on repair, upgrade, or reinstall; malformed
# values are rejected by the collector on explicit service start.
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
fi
EOF
# Keep the compiler paired with its VM; never change host java/javac.
cat >> "$STAGE/DEBIAN/postinst" <<EOF
if [[ "\$1" == configure ]]; then
  if [[ "${LABEL}" != INCOMPLETE_DEV_PACKAGE && -f "${INSTALL_DIR}/app-jdk/bin/java" && -x "${INSTALL_DIR}/app-jdk/bin/java" &&
        -f "${INSTALL_DIR}/app-jdk/bin/javac" && -x "${INSTALL_DIR}/app-jdk/bin/javac" ]]; then
    update-alternatives --install /usr/bin/openveyra-java openveyra-java "${INSTALL_DIR}/app-jdk/bin/java" ${JDK_MAJOR} \\
      --slave /usr/bin/openveyra-javac openveyra-javac "${INSTALL_DIR}/app-jdk/bin/javac"
  elif [[ "${LABEL}" == INCOMPLETE_DEV_PACKAGE ]]; then
    update-alternatives --remove openveyra-java "${INSTALL_DIR}/app-jdk/bin/java"
  else
    echo 'Bundled application JDK is incomplete; repair the package before configuring it. Existing alternatives are unchanged.' >&2
    exit 1
  fi
fi
EOF
cat > "$STAGE/DEBIAN/prerm" <<EOF
#!/usr/bin/env bash
set -e
if [ -d /run/systemd/system ]; then
  case "\$1" in
    remove|upgrade|deconfigure)
      systemctl stop "openveyra-${JDK_MAJOR}.service"
      ;;
  esac
fi
EOF
# Keep the alternatives entry intact during prerm: dpkg may subsequently
# abort removal and restore the installed package. Removing the selected entry
# early loses the user's manual preference even if the files remain installed.
cat > "$STAGE/DEBIAN/postrm" <<EOF
#!/usr/bin/env bash
set -e
case "\$1" in
  remove|purge)
    update-alternatives --remove openveyra-java "${INSTALL_DIR}/app-jdk/bin/java"
    # Remove only the enablement link declared by the packaged unit after
    # removal commits. systemctl disable is not reliable for a missing
    # unit, and can remove administrator-owned override/alias links.
    wants=/etc/systemd/system/multi-user.target.wants
    enabled="\$wants/openveyra-${JDK_MAJOR}.service"
    if [ -L "\$enabled" ] && [ "\$(readlink -f -- "\$wants")" = "\$wants" ]; then
      case "\$(readlink -- "\$enabled")" in
        /lib/systemd/system/openveyra-${JDK_MAJOR}.service|/usr/lib/systemd/system/openveyra-${JDK_MAJOR}.service|../../../../lib/systemd/system/openveyra-${JDK_MAJOR}.service|../../../../usr/lib/systemd/system/openveyra-${JDK_MAJOR}.service)
          unlink -- "\$enabled"
          ;;
      esac
    fi
    ;;
esac
EOF
cat >> "$STAGE/DEBIAN/postrm" <<'EOF'
# Leave the JDK-specific database, credentials, and account for explicit recovery.
# Avoid automatic destruction even on purge.
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
fi
EOF
chmod 0755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/prerm" "$STAGE/DEBIAN/postrm"

dpkg-deb --root-owner-group --build "$STAGE" "$OUT"
echo "Built $OUT"
