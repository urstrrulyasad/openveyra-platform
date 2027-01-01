#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
testdir="$(mktemp -d)"
trap 'rm -rf "$testdir"' EXIT
python3 - "$testdir/h2.jar" <<'PYTHON'
from pathlib import Path
from zipfile import ZipFile
import sys
jars = list(Path("enterprise/target").glob("openveyra-enterprise-*.jar"))
if len(jars) != 1:
    raise SystemExit("Expected one built enterprise JAR")
with ZipFile(jars[0]) as archive:
    entries = [n for n in archive.namelist() if n.startswith("BOOT-INF/lib/h2-") and n.endswith(".jar")]
    if len(entries) != 1:
        raise SystemExit("Expected one embedded H2 dependency")
    Path(sys.argv[1]).write_bytes(archive.read(entries[0]))
PYTHON
cp="agent/target/classes:collector/target/classes:shield-core/target/classes:security-core/target/classes:$testdir/h2.jar"
javac --release 17 -cp "$cp" -d "$testdir" tests/ObserveIntegration.java tests/ObserveAdapters.java
java -Dopenveyra.observe.enabled=true -cp "$testdir:$cp" ObserveIntegration --jdbc
java -Dopenveyra.observe.enabled=false -cp "$testdir:$cp" ObserveAdapters
java -Dopenveyra.observe.enabled=true -cp "$testdir:$cp" ObserveAdapters
