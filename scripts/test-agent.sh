#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
mkdir -p "$out/classes" "$out/test"
javac --release 17 -d "$out/classes" agent/src/main/java/org/openveyra/agent/TelemetryAgent.java
printf 'Manifest-Version: 1.0\nPremain-Class: org.openveyra.agent.TelemetryAgent\n\n' > "$out/manifest.mf"
jar cfm "$out/agent.jar" "$out/manifest.mf" -C "$out/classes" .
javac --release 17 -d "$out/test" tests/AgentIntegration.java
java -cp "$out/test" AgentIntegration "$out/agent.jar"
OPENVEYRA_ENDPOINT=invalid OPENVEYRA_TOKEN=synthetic java -javaagent:"$out/agent.jar" -version
echo "PASS: fail-open on invalid endpoint"
