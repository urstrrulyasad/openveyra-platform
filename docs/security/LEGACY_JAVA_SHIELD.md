# Deserialization protection on Java 8 and 11

OpenVeyra's Java 8/11 installer already contains the compatibility telemetry
agent at `bin/openveyra-agent.jar`. The agent now offers an explicit
`shield=protect` startup option for its JEP 290 global Java serialization filter.
Monitoring credentials or a running Studio are **not** required for the filter.
Ordinary Java execution and existing monitoring configurations remain unchanged.

Linux example for an installed JDK 8 variant:

```bash
/opt/openveyra/jdk-8/app-jdk/bin/java \
  -javaagent:/opt/openveyra/jdk-8/bin/openveyra-agent.jar=shield=protect \
  -jar application.jar
```

Windows example (PowerShell), for the installed JDK 11 variant:

```powershell
$HomeDir = "$env:ProgramFiles\OpenVeyra\jdk-11"
& "$HomeDir\app-jdk\bin\java.exe" "-javaagent:$HomeDir\bin\openveyra-agent.jar=shield=protect" -jar application.jar
```

The policy is intentionally narrow: a list of common scalar and collection
classes, array length of at most 100,000, graph depth of 32, reference count of
10,000, and the JEP 290 byte-count check at 1 MiB. Unsupported classes are
rejected. Test application compatibility before enabling this setting; the
filter is not automatically attached by the installer.

If the runtime lacks JEP 290, or an administrator/application already configured
a JVM-wide filter, explicit OpenVeyra protection refuses startup rather than
claiming a filter was installed. Do not remove a working existing policy merely
to enable this option. Use the operator-configured filter instead.

This is not a JVM sandbox or universal deserialization defense. JEP 290 has
special handling for primitives and strings, checks its limits when the JDK
invokes the filter, and does not intercept JSON, third-party serializers,
native code, or every possible application-created per-stream filter. This does
not replace schema validation, application allowlists, patched runtimes or
security assessment. No Banking certification or zero-config application
interception is implied.
