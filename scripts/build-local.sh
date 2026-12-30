#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
out="${1:-target/local}"
mkdir -p "$out"
# Build each invocation in a new temporary location to avoid stale classes.
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/agent" "$tmp/collector" "$tmp/demo"
if command -v javac >/dev/null && command -v jar >/dev/null; then
  compiler=(javac --release 17)
  jar_tool=(jar)
elif [[ "${OPENVEYRA_ALLOW_EMBEDDED_COMPILER:-0}" == 1 ]]; then
  echo "WARNING: embedded compiler source/target 17 only; API compatibility not verified." >&2
  compiler=(java -m jdk.compiler/com.sun.tools.javac.Main -source 17 -target 17)
  jar_tool=(java -m jdk.jartool/sun.tools.jar.Main)
else
  echo "Install a full JDK 17+ (javac and jar)." >&2; exit 1
fi
"${compiler[@]}" -d "$tmp/agent" agent/src/main/java/org/openveyra/agent/TelemetryAgent.java
"${compiler[@]}" -d "$tmp/collector" collector/src/main/java/org/openveyra/collector/Collector.java
"${compiler[@]}" -d "$tmp/demo" demo/src/main/java/org/openveyra/demo/DemoWorkload.java
cp -R collector/src/main/resources/. "$tmp/collector/"
printf 'Manifest-Version: 1.0\nPremain-Class: org.openveyra.agent.TelemetryAgent\n\n' > "$tmp/agent.mf"
"${jar_tool[@]}" cfm "$out/agent.jar" "$tmp/agent.mf" -C "$tmp/agent" .
"${jar_tool[@]}" cfe "$out/collector.jar" org.openveyra.collector.Collector -C "$tmp/collector" .
"${jar_tool[@]}" cfe "$out/demo.jar" org.openveyra.demo.DemoWorkload -C "$tmp/demo" .
