# Runtime dependency evidence, offline advisories and local AI-assisted triage

Opt in to a local loaded-class origin snapshot using a private POSIX directory (mode 0700, same user as JVM) and `OPENVEYRA_RUNTIME_INVENTORY_DIR=/path/to/private-dir` before launching the telemetry agent. The shutdown hook counts classes by hashed on-disk JAR code source, never records class names/paths or uploads the result. Limits: 100,000 observed classes, 256 archive paths, 16 MiB/archive and 64 MiB total hashing. Unknown/bootstrap/directory/nested archives are counted as uncertain. The opt-in snapshot adds shutdown work and mode-0600 files; the operator must rotate/delete those files. An archived hash represents the file observed at shutdown, not cryptographically proven bytes loaded earlier.

    python3 tools/advisory_workflow.py runtime-inventory snapshot.json library.jar > sbom.json

The CycloneDX-shaped SBOM distinguishes declared Maven coordinates, unknown versions and archive-level runtime observations. Runtime evidence does not prove that every component inside an archive was used.

For offline OSV updates, obtain a trusted advisory JSON array and verify its digest independently:

    python3 tools/advisory_workflow.py cache-update downloaded.json advisory-cache.json EXPECTED_SHA256
    python3 tools/advisory_workflow.py reviewed-scan sbom.json advisory-cache.json reviews.json

`reviews.json` is an array of explicit decisions with advisory ID, component (group:artifact), version, decision `false_positive`, reason and ISO expiry date. A decision only moves a finding to a retained reviewed list while unexpired; it does not delete evidence. Exact affected versions are matched; ranges are manual-review findings, not asserted safe. Digest validates integrity against a separately trusted value, not identity, freshness or exploitability. No auto-remediation.

Optional AI triage:

    python3 tools/local_ai.py telemetry.json
    python3 tools/local_ai.py telemetry.json --model YOUR_LOCALLY_INSTALLED_MODEL

The model option calls only an existing Ollama API on 127.0.0.1:11434 (no downloading, no proxy, no redirect). It sends numbered allowlisted numeric observations, without instance IDs, secrets, stack traces, arbitrary prompt text or raw dumps. The model may suggest an order only. Its JSON response must contain all and only observed IDs; otherwise deterministic fallback is used. Explanations and evidence citations (observation IDs and exact metrics) are fixed by the program, not invented model prose. Fixtures test correct ordering, redaction and unsupported output. A real local model is not supplied or evaluated yet.
