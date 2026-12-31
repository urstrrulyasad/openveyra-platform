# Community archive diagnostics

Run the installed version-specific OpenVeyra CLI on a JAR you own or are
authorized to inspect. No separate Java, Python, Node, network connection or
AI provider is required. There is no application execution, modification or
upload.

```text
openveyra scan --file application.jar
openveyra scan --file application.jar --osv-db advisories.json
openveyra scan --file application.jar --target-jdk 21
openveyra scan --file application.jar --osv-db advisories.json --target-jdk 21 --json
```

Use `openveyra-21` instead of `openveyra` for the version-specific Linux
command. The same existing scan command covers three Community diagnostic
functions:

- **Java security:** bounded CycloneDX inventory; optional offline matching
  against supplied advisory data. No advisory dataset means vulnerabilities
  were not evaluated, not a clean security result.
- **Dependency analysis:** report identified and unidentified components and
  Maven coordinates found with more than one version in the archive. A version
  conflict is a review clue, not proof of a classpath conflict or vulnerability.
- **Java migration:** opt-in `--target-jdk` (8, 11, 17, 21, 25). Screen
  base class-file headers, including recognized nested library JARs, for major
  versions newer than the target. Preview, malformed, multi-release and module
  descriptor headers are counted separately and require review. This deliberately
  does not certify linkage, dependencies absent from the archive, removed APIs,
  multi-release selection, framework support, or runtime behavior. It does not
  load class files or invoke their methods.

The CLI uses a request-scoped read-only Sentinel capability before inspecting
the operator-selected archive. Results are local, not stored in the fleet,
and no LLM or custom agent code runs. Studio's six live telemetry agents have a
separate tenant-scoped workflow interface. Archive agents do not accept
arbitrary server paths through Studio.

Exit codes: 0 = completed with no explicit findings or incomplete requested
evaluation; 2 = requested evaluation needs review or was refused; 3 = supplied
advisory match or newer base class header detected. Inventory or class header
screening never constitutes an independent security/compatibility certificate.
