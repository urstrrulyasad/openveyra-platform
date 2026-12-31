#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
testdir="$(mktemp -d)"
trap 'rm -rf "$testdir"' EXIT
cp="security-core/target/classes"
javac --release 17 -cp "$cp" -d "$testdir" tests/GovernanceIntegration.java
java -cp "$testdir:$cp" GovernanceIntegration
