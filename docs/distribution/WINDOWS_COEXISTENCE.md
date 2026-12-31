# Windows coexistence qualification

The Windows physically bundled **development fixture** workflow builds one
MSI and offline Burn EXE per JDK major. Its dependent coexistence job installs
JDK 8 (MSI), 17 (Burn), and 21 (MSI) together on a disposable Windows runner.
The script refuses to run on customer machines or over existing installations.

It probes each actual installed JVM and package, starts its physically bundled
management runtime in its own temporary working directory and port, checks
authenticated telemetry and negative cross-instance credentials, performs an
MSI repair, and selectively uninstalls the Burn-installed JDK while the others
are still serving Studio. It tests retention of the independent H2 data
through repair and selective uninstall. It cleans up all test installations.

This is explicitly **not** Windows service provisioning, per-user ACL/security
boundary qualification, cross-version upgrade/downgrade, a native-source
candidate release, or production signing. The application runtime does not
need a global JAVA_HOME. No customer data or production secrets are used.
