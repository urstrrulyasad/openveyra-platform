#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
bash scripts/build-local.sh
# Generate fresh local-only, separate secrets. Never reuse these in production.
ingest="$(python3 -c 'import secrets;print(secrets.token_hex(24))')"
read_token="$(python3 -c 'import secrets;print(secrets.token_hex(24))')"
port="${OPENVEYRA_PORT:-8080}"
if [[ ! "$port" =~ ^[0-9]+$ ]] || ((port < 1024 || port > 65535)); then echo "Set a port from 1024–65535" >&2; exit 1; fi
log="$(mktemp)"; collector=; workload=
cleanup(){ [[ -z "$workload" ]] || kill "$workload" 2>/dev/null || true; [[ -z "$collector" ]] || kill "$collector" 2>/dev/null || true; wait 2>/dev/null || true; rm -f "$log"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
OPENVEYRA_PORT="$port" OPENVEYRA_INGEST_TOKEN="$ingest" OPENVEYRA_READ_TOKEN="$read_token" java -jar target/local/collector.jar >"$log" 2>&1 &
collector=$!
ready=0
for i in {1..50}; do
  if grep -q "listening on http://127.0.0.1:$port" "$log"; then ready=1; break; fi
  if ! kill -0 "$collector" 2>/dev/null; then cat "$log" >&2; exit 1; fi
  sleep .2
done
((ready == 1)) || { echo "Collector did not start" >&2; cat "$log" >&2; exit 1; }
OPENVEYRA_ENDPOINT="http://127.0.0.1:$port/api/v1/metrics" OPENVEYRA_TOKEN="$ingest" OPENVEYRA_INTERVAL_SECONDS=2 java -Xmx128m -javaagent:target/local/agent.jar -jar target/local/demo.jar &
workload=$!
echo "Open http://127.0.0.1:$port in your browser"
echo "Local demo read token: $read_token"
echo "Press Ctrl+C to stop both processes."
wait -n "$collector" "$workload"
