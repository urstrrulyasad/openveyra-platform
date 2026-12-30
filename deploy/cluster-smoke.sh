#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
tmp="$(mktemp -d)"
cleanup(){ if [[ -n "${forward:-}" ]]; then kill "$forward" 2>/dev/null || true; fi; kind delete cluster --name openveyra-ci >/dev/null 2>&1 || true; rm -rf "$tmp"; }
trap cleanup EXIT
docker build -f deploy/Dockerfile -t openveyra:test .
kind create cluster --name openveyra-ci --wait 3m
kind load docker-image openveyra:test --name openveyra-ci
kubectl create deployment postgres --image=postgres:16
kubectl set env deployment/postgres POSTGRES_DB=openveyra_test POSTGRES_USER=openveyra_test POSTGRES_PASSWORD=synthetic-ci-only
kubectl expose deployment postgres --port=5432
kubectl rollout status deployment/postgres --timeout=2m
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout "$tmp/tls.key" -out "$tmp/tls.crt" >/dev/null 2>&1
openssl pkcs12 -export -in "$tmp/tls.crt" -inkey "$tmp/tls.key" -out "$tmp/tls.p12" -passout pass:synthetic-ci-only
kubectl create secret generic openveyra-fixture --from-file=tls.p12="$tmp/tls.p12" --from-literal=OPENVEYRA_DB_URL=jdbc:postgresql://postgres:5432/openveyra_test --from-literal=OPENVEYRA_DB_USER=openveyra_test --from-literal=OPENVEYRA_DB_PASSWORD=synthetic-ci-only --from-literal=SERVER_SSL_KEY_STORE_PASSWORD=synthetic-ci-only
helm lint deploy/chart/openveyra -f deploy/chart/test-values.yaml
helm install openveyra deploy/chart/openveyra -f deploy/chart/test-values.yaml --wait --timeout 5m
kubectl port-forward svc/openveyra 8443:8443 >"$tmp/forward.log" 2>&1 & forward=$!
for _ in {1..30}; do
  if curl -fsS --max-time 3 --cacert "$tmp/tls.crt" https://localhost:8443/health >"$tmp/health"; then break; fi
  sleep 1
done
grep -q 'UP' "$tmp/health"
curl -fsS --cacert "$tmp/tls.crt" https://localhost:8443/console/index.html | grep -q 'OpenVeyra'
test "$(curl -sS --cacert "$tmp/tls.crt" -o /dev/null -w '%{http_code}' https://localhost:8443/api/v1/instances)" = 401
test "$(kubectl exec deployment/openveyra -- id -u)" != 0
kubectl get networkpolicy openveyra
echo 'Kind deployment, TLS, console, unauthenticated denial and non-root checks passed'
