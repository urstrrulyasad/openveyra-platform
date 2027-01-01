#!/usr/bin/env bash
# Destructive fixture cleanup is confined to disposable GitHub-hosted Ubuntu runners.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && -d /run/systemd/system ]] || {
  echo "Requires a disposable GitHub-hosted systemd runner" >&2; exit 2;
}
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
artifact_dir="${1:?directory containing per-major package folders}"
upgrade_dir="${2:?directory containing versioned JDK 17 package}"
shopt -s nullglob
upgrade_files=("$upgrade_dir/"*.deb)
[[ "${#upgrade_files[@]}" == 1 ]]
upgrade="${upgrade_files[0]}"
[[ "$(dpkg-deb -f "$upgrade" Package)" == openveyra-17 ]]
upgrade_version="$(dpkg-deb -f "$upgrade" Version)"
majors=(8 17 21)
host_java="$(readlink -f /usr/bin/java)"
if update-alternatives --query openveyra-java >/dev/null 2>&1; then
  echo "Refusing to touch existing alternatives" >&2; exit 2
fi
check_selected() {
  local tool
  for tool in java javac; do
    [[ "$(readlink -f "/usr/bin/openveyra-$tool")" == "/opt/openveyra/jdk-$1/app-jdk/bin/$tool" ]]
    "/usr/bin/openveyra-$tool" -version
  done
  [[ "$(readlink -f /usr/bin/java)" == "$host_java" ]]
}
declare -A deb port read_tokens ingest_tokens credential_hashes
for m in "${majors[@]}"; do
  # Do not touch preexisting package, account, credentials or persisted state.
  if dpkg-query -s "openveyra-$m" >/dev/null 2>&1 || id "openveyra-$m" >/dev/null 2>&1; then
    echo "Refusing to touch preexisting OpenVeyra package or account" >&2; exit 2
  fi
  [[ ! -e "/var/lib/openveyra/jdk-$m" && ! -e "/opt/openveyra/jdk-$m" && ! -e "/etc/openveyra/jdk-$m.env" ]]
  shopt -s nullglob
  files=("$artifact_dir/$m/"*.deb)
  [[ "${#files[@]}" == 1 ]]
  deb[$m]="${files[0]}"
  [[ "$(dpkg-deb -f "${deb[$m]}" Package)" == "openveyra-$m" ]]
  port[$m]="$(python3 "$root/scripts/validate_build_registry.py" --jdk-version "$m" | python3 -c 'import sys,json; print(json.load(sys.stdin)["defaultPort"])')"
done
original_version="$(dpkg-deb -f "${deb[17]}" Version)"
dpkg --compare-versions "$upgrade_version" gt "$original_version"
[[ "${port[8]}" != "${port[17]}" && "${port[8]}" != "${port[21]}" && "${port[17]}" != "${port[21]}" ]]
cleanup() {
  local result=$?
  for m in "${majors[@]}"; do
    if [[ "$result" != 0 ]]; then sudo journalctl -u "openveyra-$m" --no-pager -n 60 || true; fi
    sudo systemctl stop "openveyra-$m" 2>/dev/null || true
    sudo dpkg --purge "openveyra-$m" || true
    # The package preserves data/config by design. Only dispose of these synthetic fixtures.
    sudo rm -f "/etc/openveyra/jdk-$m.env"
    sudo rm -rf "/var/lib/openveyra/jdk-$m"
  done
  exit "$result"
}
trap cleanup EXIT
# Supply bearer headers through curl's stdin rather than its process arguments.
authenticated_get() {
  local secret="$1"; shift
  printf 'header = "Authorization: Bearer %s"\n' "$secret" | curl --config - "$@"
}
ready() {
  local m="$1" url="http://127.0.0.1:${port[$1]}"
  for attempt in $(seq 1 60); do
    if curl -fsS "$url/health" >/dev/null 2>&1; then break; fi
    sleep 1
  done
  sudo systemctl is-active --quiet "openveyra-$m"
  local desktop="/usr/share/applications/openveyra-$m-studio.desktop"
  local wrapper="/opt/openveyra/jdk-$m/bin/studio-menu"
  grep -Fx "Exec=$wrapper" "$desktop"
  grep -Fx "Name=OpenVeyra JDK $m Studio" "$desktop"
  test -x "$wrapper"
  /bin/sh -n "$wrapper"
  grep -Fx "exec /usr/bin/xdg-open '$url/console/index.html'" "$wrapper"
  if command -v desktop-file-validate >/dev/null; then desktop-file-validate "$desktop"; fi
  curl -fsS "$url/health" | python3 -c 'import sys,json; d=json.load(sys.stdin); assert d["status"]=="UP" and d["storage"]=="h2-embedded"'
  curl -fsS "$url/console/index.html" >/dev/null
  authenticated_get "${read_tokens[$m]}" -fsS "$url/api/v1/instances" >/dev/null
}
for m in "${majors[@]}"; do
  sudo dpkg -i "${deb[$m]}"
  # Menu must refuse a stopped service without opening any browser.
  if env -u DISPLAY -u WAYLAND_DISPLAY -u DBUS_SESSION_BUS_ADDRESS "/opt/openveyra/jdk-$m/bin/studio-menu"; then
    echo "Expected stopped service to block desktop startup" >&2; exit 1
  fi
  conf="/etc/openveyra/jdk-$m.env"
  [[ "$(sudo stat -c '%u:%a:%h' "$conf")" == 0:600:1 ]]
  read_tokens[$m]="$(sudo sed -n 's/^OPENVEYRA_READ_TOKEN=//p' "$conf")"
  ingest_tokens[$m]="$(sudo sed -n 's/^OPENVEYRA_INGEST_TOKEN=//p' "$conf")"
  [[ "${read_tokens[$m]}" =~ ^[0-9a-f]{64}$ && "${ingest_tokens[$m]}" =~ ^[0-9a-f]{64}$ ]]
  [[ "${read_tokens[$m]}" != "${ingest_tokens[$m]}" ]]
  credential_hashes[$m]="$(sudo sha256sum "$conf" | awk '{print $1}')"
  if sudo systemctl is-active --quiet "openveyra-$m"; then echo 'Installer unexpectedly started service' >&2; exit 1; fi
  if sudo -u "openveyra-$m" test -r "$conf"; then echo 'Service account can read root credentials file' >&2; exit 1; fi
  test "$(sudo stat -c %U "/var/lib/openveyra/jdk-$m")" = "openveyra-$m"
  test "$(sudo systemctl show --property=User --value "openveyra-$m")" = "openveyra-$m"
  sudo systemctl start "openveyra-$m"
done
for m in "${majors[@]}"; do
  ready "$m"
  actual="$(/opt/openveyra/jdk-"$m"/app-jdk/bin/java -XshowSettings:properties -version 2>&1 | sed -n 's/^[[:space:]]*java.specification.version = //p')"
  [[ "${actual#1.}" == "$m" ]]
  for other in "${majors[@]}"; do
    [[ "$other" == "$m" ]] && continue
    if sudo -u "openveyra-$other" test -r "/var/lib/openveyra/jdk-$m/data/openveyra.mv.db"; then
      echo "Cross-service data access detected" >&2; exit 1
    fi
    [[ "${read_tokens[$m]}" != "${read_tokens[$other]}" && "${read_tokens[$m]}" != "${ingest_tokens[$other]}" ]]
    [[ "${ingest_tokens[$m]}" != "${read_tokens[$other]}" && "${ingest_tokens[$m]}" != "${ingest_tokens[$other]}" ]]
    status="$(authenticated_get "${read_tokens[$other]}" -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:${port[$m]}/api/v1/instances")"
    [[ "$status" == 401 || "$status" == 403 ]]
  done
  status="$(authenticated_get "${ingest_tokens[$m]}" -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:${port[$m]}/api/v1/instances")"
  [[ "$status" == 401 ]]
  authenticated_get "${read_tokens[$m]}" -fsS "http://127.0.0.1:${port[$m]}/api/v1/platform/overview" | python3 -c 'import sys,json; assert json.load(sys.stdin)["bankingMode"] is True'
  sudo test -s "/var/lib/openveyra/jdk-$m/data/openveyra.mv.db"
done
check_selected 21
sudo update-alternatives --set openveyra-java /opt/openveyra/jdk-17/app-jdk/bin/java
check_selected 17
echo 'All three installed JDKs, actual systemd services, H2 stores, and credentials isolated.'
# Reinstall only JDK 17. Its service is stopped by prerm; a deliberate start
# exercises persisted H2 state and leaves 8 and 21 running throughout.
audit_url="http://127.0.0.1:${port[17]}/api/v1/audit"
before="$(authenticated_get "${read_tokens[17]}" -fsS "$audit_url" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["events"]))')"
[[ "$before" -gt 0 ]]
pid8="$(systemctl show --property=MainPID --value openveyra-8)"
pid21="$(systemctl show --property=MainPID --value openveyra-21)"
sudo dpkg -i "${deb[17]}"
[[ "$(sudo sha256sum /etc/openveyra/jdk-17.env | awk '{print $1}')" == "${credential_hashes[17]}" ]]
if sudo systemctl is-active --quiet openveyra-17; then echo "Expected JDK 17 service to be stopped" >&2; exit 1; fi
ready 8
ready 21
sudo systemctl start openveyra-17
ready 17
after="$(authenticated_get "${read_tokens[17]}" -fsS "$audit_url" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["events"]))')"
[[ "$after" -gt "$before" ]]
# Upgrade and explicitly downgrade only this major on the same code snapshot.
# Verify actual registered version, installed marker, persisted audit and credentials.
for fixture in "$upgrade" "${deb[17]}"; do
  version="$(dpkg-deb -f "$fixture" Version)"
  sudo dpkg -i "$fixture"
  check_selected 17
  [[ "$(dpkg-query -W -f='${Version}' openveyra-17)" == "$version" ]]
  grep -Fx "packageVersion=$version" /opt/openveyra/jdk-17/openveyra-runtime.properties
  [[ "$(sudo sha256sum /etc/openveyra/jdk-17.env | awk '{print $1}')" == "${credential_hashes[17]}" ]]
  if sudo systemctl is-active --quiet openveyra-17; then echo "Unexpected auto-start during version change" >&2; exit 1; fi
  ready 8
  ready 21
  sudo systemctl start openveyra-17
  ready 17
  next="$(authenticated_get "${read_tokens[17]}" -fsS "$audit_url" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["events"]))')"
  [[ "$next" -gt "$after" ]]
  after="$next"
done
sudo dpkg --purge openveyra-17
check_selected 21
if sudo systemctl is-active --quiet openveyra-17; then echo "Expected JDK 17 service to be stopped" >&2; exit 1; fi
[[ ! -e /opt/openveyra/jdk-17/app-jdk/bin/java ]]
sudo test -s /var/lib/openveyra/jdk-17/data/openveyra.mv.db
sudo test -s /etc/openveyra/jdk-17.env
[[ "$(sudo sha256sum /etc/openveyra/jdk-17.env | awk '{print $1}')" == "${credential_hashes[17]}" ]]
ready 8
ready 21
[[ "$(systemctl show --property=MainPID --value openveyra-8)" == "$pid8" ]]
[[ "$(systemctl show --property=MainPID --value openveyra-21)" == "$pid21" ]]
echo 'PASS: side-by-side install, same-version reinstall, versioned upgrade/downgrade, persisted H2, and selective purge; unrelated service PIDs unchanged.'
