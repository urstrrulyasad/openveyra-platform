#!/usr/bin/env bash
# Synthetic command fixtures test the retry policy, not Maven/JVM correctness.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
cat >"$tmp/mvn" <<'MOCK'
#!/usr/bin/env bash
n=0
if [[ -f "$OV_RETRY_COUNT" ]]; then read -r n <"$OV_RETRY_COUNT"; fi
n=$((n + 1))
printf '%d\n' "$n" >"$OV_RETRY_COUNT"
printf '%s\n' "$*" >>"$OV_RETRY_ARGS"
case "$OV_RETRY_SCENARIO" in
  transient)
    if (( n == 1 )); then
      echo '[ERROR] Plugin synthetic:test:pom:1 could not be resolved: status code: 429'
      exit 1
    fi
    exit 0 ;;
  persistent)
    echo '[ERROR] Could not resolve dependencies: status code: 503'
    exit 2 ;;
  test-failure)
    echo '[ERROR] Tests run: 1, Failures: 1, Errors: 0'
    echo '[ERROR] There are test failures.'
    exit 3 ;;
  mixed)
    echo '[ERROR] Plugin synthetic:test:pom:1 could not be resolved: status code: 429'
    echo '[ERROR] COMPILATION ERROR'
    exit 4 ;;
  permanent)
    echo '[ERROR] Plugin synthetic:test:pom:1 could not be resolved: status code: 404'
    exit 5 ;;
  unrelated)
    echo 'status code: 429'
    exit 6 ;;
  *) exit 99 ;;
esac
MOCK
cat >"$tmp/sleep" <<'MOCK'
#!/usr/bin/env bash
exit 0
MOCK
chmod 700 "$tmp/mvn" "$tmp/sleep"
export PATH="$tmp:$PATH" OV_RETRY_COUNT="$tmp/count" OV_RETRY_ARGS="$tmp/args"
run_case() {
    local scenario="$1" expected_status="$2" expected_attempts="$3"
    rm -f -- "$OV_RETRY_COUNT" "$OV_RETRY_ARGS"
    export OV_RETRY_SCENARIO="$scenario"
    local rc=0
    bash scripts/mvn-ci.sh -B clean verify >/dev/null 2>&1 || rc=$?
    [[ "$rc" == "$expected_status" ]]
    [[ "$(cat "$OV_RETRY_COUNT")" == "$expected_attempts" ]]
    [[ "$(head -n1 "$OV_RETRY_ARGS")" == '-B clean verify' ]]
    if (( expected_attempts > 1 )); then
        [[ "$(sed -n '2p' "$OV_RETRY_ARGS")" == '-U -B clean verify' ]]
    fi
    printf 'PASS: %s (%s attempts, exit %s)\n' "$scenario" "$expected_attempts" "$rc"
}
run_case transient 0 2
run_case persistent 2 3
run_case test-failure 3 1
run_case mixed 4 1
run_case permanent 5 1
run_case unrelated 6 1
