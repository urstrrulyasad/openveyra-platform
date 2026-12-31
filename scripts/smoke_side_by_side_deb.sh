#!/usr/bin/env bash
# Destructive fixture cleanup is confined to disposable GitHub-hosted Ubuntu runners.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && -d /run/systemd/system ]] || {
  echo "Requires a disposable GitHub-hosted systemd runner" >&2; exit 2;
}
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
artifact_dir="${1:?directory containing per-major package folders}"
majors=(8 17 21)
declare -A deb port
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
sudo install -d -m 0755 /etc/openveyra

ready() {
  local m="$1" url="http://127.0.0.1:${port[$1]}"
  for attempt in $(seq 1 60); do
    if curl -fsS "$url/health" >/dev/null 2>&1; then break; fi
    sleep 1
  done
  sudo systemctl is-active --quiet "openveyra-$m"
  curl -fsS "$url/health" | python3 -c 'import sys,json; d=json.load(sys.stdin); assert d["status"]=="UP" and d["storage"]=="h2-embedded"'
  curl -fsS "$url/console/index.html" >/dev/null
  curl -fsS -H "Authorization: Bearer synthetic-ci-only-read-token-$m" "$url/api/v1/instances" >/dev/null
}
for m in "${majors[@]}"; do
  sudo dpkg -i "${deb[$m]}"
  sudo install -m 0600 /dev/null "/etc/openveyra/jdk-$m.env"
  printf 'OPENVEYRA_INGEST_TOKEN=synthetic-ci-only-ingest-token-%s\nOPENVEYRA_READ_TOKEN=synthetic-ci-only-read-token-%s\n' "$m" "$m" |
    sudo tee "/etc/openveyra/jdk-$m.env" >/dev/null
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
    status="$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer synthetic-ci-only-read-token-$other" "http://127.0.0.1:${port[$m]}/api/v1/instances")"
    [[ "$status" == 401 || "$status" == 403 ]]
  done
  sudo test -s "/var/lib/openveyra/jdk-$m/data/openveyra.mv.db"
done
echo 'All three installed JDKs, actual systemd services, H2 stores, and credentials isolated.'
# Reinstall only JDK 17. Its service is stopped by prerm; a deliberate start
# exercises persisted H2 state and leaves 8 and 21 running throughout.
audit_url="http://127.0.0.1:${port[17]}/api/v1/audit"
audit_token='Authorization: Bearer synthetic-ci-only-read-token-17'
before="$(curl -fsS -H "$audit_token" "$audit_url" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["events"]))')"
[[ "$before" -gt 0 ]]
pid8="$(systemctl show --property=MainPID --value openveyra-8)"
pid21="$(systemctl show --property=MainPID --value openveyra-21)"
sudo dpkg -i "${deb[17]}"
if sudo systemctl is-active --quiet openveyra-17; then echo "Expected JDK 17 service to be stopped" >&2; exit 1; fi
ready 8
ready 21
sudo systemctl start openveyra-17
ready 17
after="$(curl -fsS -H "$audit_token" "$audit_url" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["events"]))')"
[[ "$after" -gt "$before" ]]
sudo dpkg --purge openveyra-17
if sudo systemctl is-active --quiet openveyra-17; then echo "Expected JDK 17 service to be stopped" >&2; exit 1; fi
[[ ! -e /opt/openveyra/jdk-17/app-jdk/bin/java ]]
sudo test -s /var/lib/openveyra/jdk-17/data/openveyra.mv.db
sudo test -s /etc/openveyra/jdk-17.env
ready 8
ready 21
[[ "$(systemctl show --property=MainPID --value openveyra-8)" == "$pid8" ]]
[[ "$(systemctl show --property=MainPID --value openveyra-21)" == "$pid21" ]]
echo 'PASS: side-by-side install, same-version reinstall, persisted H2, and selective purge; unrelated service PIDs unchanged.'
