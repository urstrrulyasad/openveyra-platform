# Linux physically bundled DEV package

This is an explicitly **development-only** integration path, not a production
OpenVeyra JDK distribution. Application and management runtime inputs are local,
trusted build fixtures (for example, Temurin). The source-build and signature
qualification gates remain open.

Build Studio with the lockfile, then compile the platform:

```bash
(cd console && npm ci && npm run test:unit && npm run build)
mkdir -p enterprise/src/main/resources/web/console
cp -R console/dist/browser/. enterprise/src/main/resources/web/console/
mvn -B clean verify
```

Supply a full JDK matching the selected major and a separate Java 17+ management
runtime directory containing the required modules. Both are copied physically
into the development installer; no external host Java is selected by the
installed CLI or service.

```bash
./build.sh --jdk-version 21 --mode dev --format deb --skip-maven \
  --app-jdk-home /path/to/jdk21 \
  --mgmt-runtime-home /path/to/private-management-runtime
```

The builder requires executable Java and javac, matching application major,
management modules, relocatable runtime trees, and a nonempty embedded
Studio index. Both runtime copies are probed after staging. Absolute or
escaping symbolic links and special files are rejected. A full JDK may be
supplied as the management runtime for development, but CI creates a separate
jlink runtime.

After installing the resulting development DEB on a disposable test VM:

```bash
/opt/openveyra/jdk-21/app-jdk/bin/java -version
/opt/openveyra/jdk-21/app-jdk/bin/javac -version
openveyra-21 doctor --json
```

The installed CLI uses its private management runtime and selected service port.
The package includes the optional systemd service and creates distinct random
credentials in the root-owned private environment file if absent. It does not
automatically start/enable the service or change the host's global Java
selection. Start Studio only when needed, as described in
[Linux service lifecycle](LINUX_SERVICE_LIFECYCLE.md).

The expected development label is `DEV-FIXTURE-NOT-FOR-RELEASE`. A healthy
doctor verifies layout and live runtime identity, not provenance or GPG
signing. Native OpenVeyra-built JDKs, signed runtime manifests, package signing,
security updates, install/upgrade/uninstall qualification on clean machines,
and independent banking/security validation are still required. The other
development fixture path with no runtime homes remains explicitly incomplete.
