#!/usr/bin/env bash
# Disposable Ubuntu test runner only. This deliberately does not qualify production lifecycle.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
major="${1:?JDK major required}"
deb="${2:?DEB path required}"
case "$major" in 8|11|17|21|25) ;; *) exit 2;; esac
install="/opt/openveyra/jdk-$major"
package="openveyra-$major"
launch="/usr/local/bin/$package"
port="$(python3 "$ROOT/scripts/validate_build_registry.py" --jdk-version "$major" | python3 -c 'import json,sys; print(json.load(sys.stdin)["defaultPort"])')"
temp="$(mktemp -d)"
server_pid=""
cleanup() {
  rc=$?
  if [[ -n "$server_pid" ]]; then kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; fi
  if [[ "$rc" != 0 && -f "$temp/server.log" ]]; then tail -80 "$temp/server.log"; fi
  sudo dpkg --purge "$package" || true
  rm -rf "$temp"
}
trap cleanup EXIT
sudo dpkg -i "$deb"
"$install/app-jdk/bin/java" -version
"$install/app-jdk/bin/javac" -version
cat > "$temp/Smoke.java" <<'JAVA'
class Smoke {
    public static void main(String[] args) {
        String v = System.getProperty("java.specification.version");
        int major = Integer.parseInt(v.startsWith("1.") ? v.substring(2) : v);
        if (major != Integer.parseInt(args[0])) throw new AssertionError("Wrong installed JDK");
        System.out.println("Installed application Java smoke passed");
    }
}
JAVA
"$install/app-jdk/bin/javac" "$temp/Smoke.java"
"$install/app-jdk/bin/java" -cp "$temp" Smoke "$major"
env -u JAVA_HOME "$launch" doctor --json > "$temp/doctor.json"
cat "$temp/doctor.json"
python3 - "$temp/doctor.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
assert d["healthy"] and d["appJdkBundled"] and d["managementRuntimeBundled"] and d["studioBundled"]
assert not d["externalDepsRequired"] and d["qualificationStatus"] == "DEV-FIXTURE-NOT-FOR-RELEASE"
PY
(
  cd "$temp"
  exec env OPENVEYRA_PORT="$port" OPENVEYRA_INGEST_TOKEN=synthetic-ci-only-ingest-token OPENVEYRA_READ_TOKEN=synthetic-ci-only-read-token \
    "$install/mgmt-runtime/bin/java" -jar "$install/bin/openveyra-enterprise.jar"
) > "$temp/server.log" 2>&1 &
server_pid=$!
for attempt in $(seq 1 60); do
  if curl --fail --silent "http://127.0.0.1:$port/health" > /dev/null; then break; fi
  kill -0 "$server_pid"
  sleep 1
done
curl --fail --silent "http://127.0.0.1:$port/health"
curl --fail --silent "http://127.0.0.1:$port/console/index.html" > "$temp/studio.html"
test -s "$temp/studio.html"
curl --fail --silent -H 'Authorization: Bearer synthetic-ci-only-read-token' "http://127.0.0.1:$port/api/v1/platform/license" > "$temp/license.json"
curl --fail --silent -H 'Authorization: Bearer synthetic-ci-only-read-token' "http://127.0.0.1:$port/api/v1/platform/agents" > "$temp/agents.json"
python3 - "$temp/license.json" "$temp/agents.json" <<'PY'
import json,sys
license=json.load(open(sys.argv[1])); agents=json.load(open(sys.argv[2]))
assert license["edition"] == "Community" and not license["enterpriseActive"]
assert license["standardJvmAllowed"] and license["essentialSecurityAllowed"] and license["auditReadAllowed"]
assert len(agents)==9 and all(a["edition"]=="Community" for a in agents)
PY
echo "Installed Community candidate checks passed for JDK $major"
